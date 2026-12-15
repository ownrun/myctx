use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, SecondsFormat, Utc};
use lifecontext_console::SourcesState;
use lifecontext_core::config::Config;
use lifecontext_core::db::{DbPools, TxContext};
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::{
    AuthUser, BlobStore, CapabilityStore, FileLinkInfo, FileStorageKind, MintUploadRequest,
    UploadTarget, parse_blob_sha256_uri,
};
use lifecontext_files::{DirectUploadRequest, store_direct_upload};
use lifecontext_sources::store::{
    AuditEvent, CredentialUpdate, SourceAuditAction, SourceAuditActor, SourceAuditMeta,
    SourceConfig, SourceKind, SyncMode, dismiss_triage_key_with_audit, get_user_source,
    insert_audit_event, list_user_sources, undismiss_triage_key_with_audit,
    update_source_tx_with_options, validate_email_external_key, validate_paperless_doc_id,
    validate_paperless_external_key, validate_source_name,
};
use lifecontext_sources::{
    EmailFeedHit, EmailFeedRequest, EmailImportStatus, EmailThreadMember, ImapSearchRequest,
    ImportEmailRequest, ImportEmailThreadRequest, ImportPaperlessRequest, ImportThreadMessageRef,
    MAX_THREAD_IMPORT_MESSAGES, SourceDraft, SourceDraftStore, SourceSyncEngine, SyncAuditContext,
    query_source_import_stats, validate_and_normalize_base_url,
};
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::json;
use sqlx::Row;
use tokio::io::AsyncReadExt;
use uuid::Uuid;

use crate::schema::{
    ACCEPTED_UPLOAD_MIME_TYPES, AclRole, ArchiveItemInput, ArchiveItemOutput, BulkArchiveOutput,
    CatalogEntry, CircleLinkAccess, CircleMemberSummary, CircleSummary, ClearableField,
    CreateUploadLinkInput, CreateUploadLinkOutput, DEFAULT_GET_BODY_CHARS, EmailAttachmentSummary,
    EmailSearchThreadMember, ExpiringItemSummary, GetFileInput, GetFileOutput, GetItemInput,
    GetItemOutput, GetSecretInput, GetSecretOutput, GetSourceItemInput, GetSourceItemOutput,
    INLINE_IMAGE_MIME_TYPES, ImportSourceItemInput, ImportSourceItemOutput, ItemCircleInfo,
    ItemLinkEntry, ItemLinks, ItemMemberInfo, MAX_BODY_CHARS, MAX_BULK_ARCHIVE_IDS,
    MAX_CREATE_CIRCLES, MAX_CREATE_CO_OWNERS, MAX_DESCRIPTION_CHARS, MAX_GET_BODY_CHARS,
    MAX_LINK_NOTE_CHARS, MAX_QUERY_CHARS, MAX_SEARCH_TAGS_COUNT, MAX_SECRET_BYTES, MAX_TAGS_COUNT,
    MAX_TITLE_CHARS, MIN_GET_BODY_CHARS, ManageCircleAction, ManageCircleInput,
    ManageCircleListOutput, ManageCircleOutput, ManageItemAccessAction, ManageItemAccessInput,
    ManageItemAccessOutput, ManageItemAction, ManageItemInput, ManageItemLinksAction,
    ManageItemLinksInput, ManageItemLinksOutput, ManageSourceAction, ManageSourceInput,
    ManageSourceSetupLinkOutput, ManageSourceSyncOutput, ManageSourceTriageOutput,
    ManageSourceUpdateOutput, MoveItemSpaceInput, MoveItemSpaceOutput, OrientInput, OrientOutput,
    OrientSourceSummary, RecentItemSummary, ReplacingFileInfo, RestoreItemInput, RestoreItemOutput,
    SaveItemInput, SaveItemOutput, SearchHit, SearchItemsInput, SearchItemsOutput,
    SearchSourceStatus, SearchSourcesInput, SearchSourcesOutput, SetSecretInput, SetSecretOutput,
    SourceSearchHit, UploadFileInput, UploadFileOutput, decode_upload_content,
    normalize_link_relation, normalize_member_role, normalize_opt_space, normalize_space,
    normalize_tags, parse_email_status_filter, parse_opt_imap_date_filter, parse_opt_timestamp,
    parse_opt_uuid, parse_uuid, validate_body_offset, validate_external_key, validate_imap_folder,
    validate_imap_search_term, validate_opt_reason, validate_reason, validate_upload_filename,
};

#[derive(Clone)]
pub struct ToolDeps {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub caps: Arc<dyn CapabilityStore>,
    pub blobs: Arc<dyn BlobStore>,
    pub sources: Option<Arc<SourcesState>>,
}

fn json_success<T: serde::Serialize>(val: &T) -> Result<CallToolResult, AppError> {
    let text = serde_json::to_string(val).map_err(|e| AppError::Internal(e.into()))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

fn classify_file_storage(has_data: bool, external_uri: Option<&str>) -> FileStorageKind {
    if external_uri.and_then(parse_blob_sha256_uri).is_some() {
        FileStorageKind::Blob
    } else if has_data {
        FileStorageKind::Inline
    } else {
        FileStorageKind::External
    }
}

async fn resolve_file_size(
    blobs: &dyn BlobStore,
    sql_size_bytes: Option<i32>,
    external_uri: Option<&str>,
) -> Option<u64> {
    if let Some(sz) = sql_size_bytes
        && sz >= 0
    {
        return Some(sz as u64);
    }
    if let Some(hex) = external_uri.and_then(parse_blob_sha256_uri)
        && let Ok(Some(meta)) = blobs.stat(hex).await
    {
        return Some(meta.size_bytes);
    }
    None
}

// ============================================================================
// 1. orient
// ============================================================================

pub async fn orient(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: OrientInput,
) -> Result<CallToolResult, AppError> {
    let space = normalize_opt_space(input.space.as_deref())?;
    let recent_limit = input.recent_limit.unwrap_or(10);
    if recent_limit > 20 {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`recent_limit` must be between 0 and 20.",
        ));
    }
    let catalog_limit = input.catalog_limit.unwrap_or(100);
    if !(1..=200).contains(&catalog_limit) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`catalog_limit` must be between 1 and 200.",
        ));
    }
    let expiring_days = input.expiring_days.unwrap_or(90);
    if !(1..=365).contains(&expiring_days) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`expiring_days` must be between 1 and 365.",
        ));
    }

    let ctx = TxContext::read_only(
        auth.user_id,
        auth.actor.clone(),
        deps.pools.default_statement_timeout_ms(),
    );

    let mut output =
        deps.pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    let who = sqlx::query(
                        "SELECT user_id, username, allowed_spaces, can_access_vault
                         FROM context.whoami()",
                    )
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let _user_id: Option<Uuid> = who.get("user_id");
                    let db_user: String = who.get("username");
                    let allowed_spaces: Vec<String> = who.get("allowed_spaces");
                    let can_access_vault: bool = who.get("can_access_vault");

                    let circle_rows = sqlx::query(
                        "SELECT circle, role, auto_co_own, description, member_count, item_count
                     FROM context.my_circles()",
                    )
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let member_rows = sqlx::query(
                        "SELECT cm.circle, u.username AS member, cm.role
                         FROM context.circle_members cm
                         JOIN context.user_directory u ON u.id = cm.user_id
                         ORDER BY cm.circle, u.username",
                    )
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let mut members_by_circle: HashMap<String, Vec<CircleMemberSummary>> =
                        HashMap::new();
                    for mr in member_rows {
                        let circle_name: String = mr.get("circle");
                        members_by_circle.entry(circle_name).or_default().push(
                            CircleMemberSummary {
                                member: mr.get("member"),
                                role: mr.get("role"),
                            },
                        );
                    }

                    let circles: Vec<CircleSummary> = circle_rows
                        .into_iter()
                        .map(|r| {
                            let name: String = r.get("circle");
                            let members = members_by_circle.remove(&name).unwrap_or_default();
                            CircleSummary {
                                name,
                                description: r.get("description"),
                                my_role: r.get("role"),
                                auto_co_own: r.get("auto_co_own"),
                                member_count: r.get("member_count"),
                                item_count: r.get("item_count"),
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
                        can_access_vault,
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

    if deps.sources.as_ref().is_some_and(|s| s.sources_enabled()) {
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
    let expiring_within_days = input.expiring_within_days;

    let ctx = TxContext::read_only(
        auth.user_id,
        auth.actor.clone(),
        deps.pools.default_statement_timeout_ms(),
    );

    let output = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                // Dedicated expiring_soon browse mode when `expiring_within_days` is set without a text query
                if let Some(days) = expiring_within_days
                    && query.is_none()
                {
                    let rows = sqlx::query(
                        "SELECT id, space, title, tags, starts_on, ends_on, days_left, updated_at,
                                context.my_item_access_name(id) AS my_access
                         FROM context.expiring_soon
                         WHERE days_left <= $1
                           AND ($2 OR days_left >= 0)
                           AND (
                             $3::text IS NULL
                             OR space = $3
                             OR EXISTS (
                               SELECT 1 FROM context.item_circles ic
                               WHERE ic.item_id = context.expiring_soon.id AND ic.circle = $3
                             )
                           )
                           AND ($4::text[] IS NULL OR tags @> $4)
                         ORDER BY ends_on ASC
                         LIMIT $5",
                    )
                    .bind(days)
                    .bind(include_overdue)
                    .bind(space.as_deref())
                    .bind(tags.as_deref())
                    .bind(i64::from(limit) + 1)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let has_more = rows.len() > limit as usize;
                    let items: Vec<SearchHit> = rows
                        .into_iter()
                        .take(limit as usize)
                        .map(|r| SearchHit {
                            id: r.get("id"),
                            space: r.get("space"),
                            title: r.get("title"),
                            snippet: None,
                            tags: r.get("tags"),
                            external_key: None,
                            starts_on: r.get("starts_on"),
                            ends_on: r.get("ends_on"),
                            days_left: Some(r.get("days_left")),
                            version: None,
                            updated_at: r.get("updated_at"),
                            updated_by: None,
                            score: None,
                            match_type: "expiring".to_string(),
                            my_access: r.get("my_access"),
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

                let rows = sqlx::query(
                    "SELECT
                       id, space, title, snippet, tags, external_key,
                       starts_on, ends_on, version, updated_at, updated_by,
                       score, match_type,
                       context.my_item_access_name(id) AS my_access
                     FROM context.search(
                       p_query            => $1::text,
                       p_space            => $2::text,
                       p_tags             => $3::text[],
                       p_include_archived => $4::boolean,
                       p_limit            => $5::integer
                     )
                     WHERE ($6::integer IS NULL OR (
                       ends_on IS NOT NULL
                       AND ends_on <= now() + make_interval(days => $6)
                       AND ($7::boolean OR ends_on >= now())
                     ))
                     LIMIT $8",
                )
                .bind(query.as_deref())
                .bind(space.as_deref())
                .bind(tags.as_deref())
                .bind(include_archived)
                .bind(p_limit)
                .bind(expiring_within_days)
                .bind(include_overdue)
                .bind(i64::from(limit) + 1)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let has_more = rows.len() > limit as usize;
                let items: Vec<SearchHit> = rows
                    .into_iter()
                    .take(limit as usize)
                    .map(|r| SearchHit {
                        id: r.get("id"),
                        space: r.get("space"),
                        title: r.get("title"),
                        snippet: Some(r.get("snippet")),
                        tags: r.get("tags"),
                        external_key: r.get("external_key"),
                        starts_on: r.get("starts_on"),
                        ends_on: r.get("ends_on"),
                        days_left: None,
                        version: Some(r.get("version")),
                        updated_at: r.get("updated_at"),
                        updated_by: Some(r.get("updated_by")),
                        score: Some(r.get("score")),
                        match_type: r.get("match_type"),
                        my_access: r.get("my_access"),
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

struct RawFileRow {
    id: Uuid,
    item_id: Uuid,
    filename: String,
    description: String,
    mime_type: String,
    external_uri: Option<String>,
    has_data: bool,
    size_bytes: Option<i32>,
    checksum: String,
    created_by: String,
    created_at: DateTime<Utc>,
}

pub async fn get_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetItemInput,
) -> Result<CallToolResult, AppError> {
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

    let ctx = TxContext::read_only(
        auth.user_id,
        auth.actor.clone(),
        deps.pools.default_statement_timeout_ms(),
    );

    let (mut item, raw_files) = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                let row = match lookup {
                    ItemLookup::ById {
                        id,
                        include_archived: false,
                    } => {
                        sqlx::query(
                            "SELECT
                               id, space, title,
                               substring(body FROM ($2::integer + 1) FOR $3::integer) AS body,
                               char_length(body)::integer AS body_total_chars,
                               tags, external_key, starts_on, ends_on,
                               version, NULL::timestamptz AS archived_at,
                               created_by, updated_by, created_at, updated_at,
                               context.my_item_access_name(id) AS my_access,
                               pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault
                             FROM context.active_items
                             WHERE id = $1::uuid",
                        )
                        .bind(id)
                        .bind(body_offset_i32)
                        .bind(max_body_chars as i32)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                    }
                    ItemLookup::ById {
                        id,
                        include_archived: true,
                    } => {
                        sqlx::query(
                            "SELECT
                               id, space, title,
                               substring(body FROM ($2::integer + 1) FOR $3::integer) AS body,
                               char_length(body)::integer AS body_total_chars,
                               tags, external_key, starts_on, ends_on,
                               version, archived_at,
                               created_by, updated_by, created_at, updated_at,
                               context.my_item_access_name(id) AS my_access,
                               pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault
                             FROM context.items
                             WHERE id = $1::uuid",
                        )
                        .bind(id)
                        .bind(body_offset_i32)
                        .bind(max_body_chars as i32)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                    }
                    ItemLookup::ByExternalKey {
                        space,
                        external_key,
                    } => {
                        sqlx::query(
                            "SELECT
                               id, space, title,
                               substring(body FROM ($3::integer + 1) FOR $4::integer) AS body,
                               char_length(body)::integer AS body_total_chars,
                               tags, external_key, starts_on, ends_on,
                               version, NULL::timestamptz AS archived_at,
                               created_by, updated_by, created_at, updated_at,
                               context.my_item_access_name(id) AS my_access,
                               pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault
                             FROM context.active_items
                             WHERE space = $1 AND external_key = $2",
                        )
                        .bind(space)
                        .bind(external_key)
                        .bind(body_offset_i32)
                        .bind(max_body_chars as i32)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                    }
                }
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let item_id: Uuid = row.get("id");
                let latest_version: i32 = row.get("version");
                let my_access: String = row
                    .get::<Option<String>, _>("my_access")
                    .unwrap_or_else(|| "read".to_string());
                let can_access_vault: bool = row.get("can_access_vault");

                let members: Vec<ItemMemberInfo> = sqlx::query(
                    "SELECT u.username AS member, im.role, im.from_version
                     FROM context.item_members im
                     JOIN context.user_directory u ON u.id = im.user_id
                     WHERE im.item_id = $1::uuid
                     ORDER BY u.username",
                )
                .bind(item_id)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|r| ItemMemberInfo {
                    member: r.get("member"),
                    role: r.get("role"),
                    from_version: r.get("from_version"),
                })
                .collect();

                let circles: Vec<ItemCircleInfo> = sqlx::query(
                    "SELECT circle, access, from_version
                     FROM context.item_circles
                     WHERE item_id = $1::uuid
                     ORDER BY circle",
                )
                .bind(item_id)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|r| ItemCircleInfo {
                    circle: r.get("circle"),
                    access: r.get("access"),
                    from_version: r.get("from_version"),
                })
                .collect();

                let outgoing: Vec<ItemLinkEntry> = sqlx::query(
                    "SELECT
                       l.to_id AS item_id,
                       i.title,
                       i.space,
                       i.external_key,
                       (i.archived_at IS NOT NULL) AS archived,
                       l.relation,
                       l.note
                     FROM context.item_links l
                     JOIN context.items i ON i.id = l.to_id
                     WHERE l.from_id = $1::uuid
                     ORDER BY l.relation, i.title, l.to_id
                     LIMIT 50",
                )
                .bind(item_id)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|r| ItemLinkEntry {
                    item_id: r.get("item_id"),
                    title: r.get("title"),
                    space: r.get("space"),
                    external_key: r.get("external_key"),
                    archived: r.get("archived"),
                    relation: r.get("relation"),
                    note: r.get("note"),
                })
                .collect();

                let incoming: Vec<ItemLinkEntry> = sqlx::query(
                    "SELECT
                       l.from_id AS item_id,
                       i.title,
                       i.space,
                       i.external_key,
                       (i.archived_at IS NOT NULL) AS archived,
                       l.relation,
                       l.note
                     FROM context.item_links l
                     JOIN context.items i ON i.id = l.from_id
                     WHERE l.to_id = $1::uuid
                     ORDER BY l.relation, i.title, l.from_id
                     LIMIT 50",
                )
                .bind(item_id)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|r| ItemLinkEntry {
                    item_id: r.get("item_id"),
                    title: r.get("title"),
                    space: r.get("space"),
                    external_key: r.get("external_key"),
                    archived: r.get("archived"),
                    relation: r.get("relation"),
                    note: r.get("note"),
                })
                .collect();

                let links = if outgoing.is_empty() && incoming.is_empty() {
                    None
                } else {
                    Some(ItemLinks { outgoing, incoming })
                };

                // Only query vault.* when current_user has USAGE on schema vault (avoids plan-time 42501).
                let (raw_files, has_secret) = if can_access_vault {
                    let files = sqlx::query(
                        "SELECT id, item_id, filename, description, mime_type, external_uri,
                                has_data, size_bytes, checksum, created_by, created_at
                         FROM vault.active_files
                         WHERE item_id = $1::uuid
                         ORDER BY created_at DESC, id DESC
                         LIMIT 50",
                    )
                    .bind(item_id)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .into_iter()
                    .map(|r| RawFileRow {
                        id: r.get("id"),
                        item_id: r.get("item_id"),
                        filename: r.get("filename"),
                        description: r.get("description"),
                        mime_type: r.get("mime_type"),
                        external_uri: r.get("external_uri"),
                        has_data: r.get("has_data"),
                        size_bytes: r.get("size_bytes"),
                        checksum: r.get("checksum"),
                        created_by: r.get("created_by"),
                        created_at: r.get("created_at"),
                    })
                    .collect();

                    let has_sec: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM vault.secrets WHERE item_id = $1::uuid)",
                    )
                    .bind(item_id)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    (files, Some(has_sec))
                } else {
                    (Vec::new(), None)
                };

                if let Some(req_ver) = requested_version {
                    let ver_row = sqlx::query(
                        "SELECT
                           version, changed_at, changed_by, actor_app, change_reason, changed_fields,
                           space, title,
                           substring(COALESCE(body, '') FROM ($3::integer + 1) FOR $4::integer) AS body,
                           char_length(COALESCE(body, ''))::integer AS body_total_chars,
                           tags, starts_on, ends_on, archived_at
                         FROM context.item_versions
                         WHERE item_id = $1::uuid AND version = $2::integer
                         ORDER BY changed_at DESC
                         LIMIT 1",
                    )
                    .bind(item_id)
                    .bind(req_ver)
                    .bind(body_offset_i32)
                    .bind(max_body_chars as i32)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .ok_or_else(|| {
                        AppError::tool(
                            McpErrorCode::NotFound,
                            "Requested item version not found.",
                        )
                    })?;

                    let body: String = ver_row.get("body");
                    let body_total_chars: i32 = ver_row.get("body_total_chars");
                    let returned_chars = body.chars().count() as u32;
                    let end_pos = body_offset.saturating_add(returned_chars);
                    let body_truncated = (end_pos as i64) < i64::from(body_total_chars);
                    let next_body_offset = body_truncated.then_some(end_pos);
                    let changed_at: DateTime<Utc> = ver_row.get("changed_at");
                    let changed_by: String = ver_row.get("changed_by");

                    let out = GetItemOutput {
                        id: item_id,
                        space: ver_row.get("space"),
                        my_access,
                        title: ver_row.get("title"),
                        body,
                        body_offset,
                        body_total_chars,
                        body_truncated,
                        next_body_offset,
                        tags: ver_row.get("tags"),
                        external_key: row.get("external_key"),
                        starts_on: ver_row.get("starts_on"),
                        ends_on: ver_row.get("ends_on"),
                        version: ver_row.get("version"),
                        latest_version,
                        is_historical: true,
                        archived_at: ver_row.get("archived_at"),
                        created_by: row.get("created_by"),
                        updated_by: changed_by.clone(),
                        created_at: row.get("created_at"),
                        updated_at: changed_at,
                        changed_at: Some(changed_at),
                        changed_by: Some(changed_by),
                        actor_app: ver_row.get("actor_app"),
                        change_reason: ver_row.get("change_reason"),
                        changed_fields: Some(ver_row.get("changed_fields")),
                        files: Vec::new(),
                        has_secret,
                        members,
                        circles,
                        links,
                    };
                    return Ok((out, raw_files));
                }

                let body: String = row.get("body");
                let body_total_chars: i32 = row.get("body_total_chars");
                let returned_chars = body.chars().count() as u32;
                let end_pos = body_offset.saturating_add(returned_chars);
                let body_truncated = (end_pos as i64) < i64::from(body_total_chars);
                let next_body_offset = body_truncated.then_some(end_pos);

                let out = GetItemOutput {
                    id: item_id,
                    space: row.get("space"),
                    my_access,
                    title: row.get("title"),
                    body,
                    body_offset,
                    body_total_chars,
                    body_truncated,
                    next_body_offset,
                    tags: row.get("tags"),
                    external_key: row.get("external_key"),
                    starts_on: row.get("starts_on"),
                    ends_on: row.get("ends_on"),
                    version: latest_version,
                    latest_version,
                    is_historical: false,
                    archived_at: row.get("archived_at"),
                    created_by: row.get("created_by"),
                    updated_by: row.get("updated_by"),
                    created_at: row.get("created_at"),
                    updated_at: row.get("updated_at"),
                    changed_at: None,
                    changed_by: None,
                    actor_app: None,
                    change_reason: None,
                    changed_fields: None,
                    files: Vec::new(),
                    has_secret,
                    members,
                    circles,
                    links,
                };
                Ok((out, raw_files))
            })
        })
        .await?;

    // Resolve Tier-2 blob sizes from disk outside the DB transaction.
    for rf in raw_files {
        let storage = classify_file_storage(rf.has_data, rf.external_uri.as_deref());
        let size_bytes = resolve_file_size(
            deps.blobs.as_ref(),
            rf.size_bytes,
            rf.external_uri.as_deref(),
        )
        .await;
        item.files.push(FileLinkInfo {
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

    json_success(&item)
}

enum ItemLookup {
    ById { id: Uuid, include_archived: bool },
    ByExternalKey { space: String, external_key: String },
}

// ============================================================================
// 4. save_item
// ============================================================================

pub async fn save_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SaveItemInput,
) -> Result<CallToolResult, AppError> {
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

    let starts_on = parse_opt_timestamp(input.starts_on.as_deref(), "starts_on")?;
    let ends_on = parse_opt_timestamp(input.ends_on.as_deref(), "ends_on")?;
    let external_key = match input.external_key.as_deref() {
        None => None,
        Some(raw) => Some(validate_external_key(raw)?),
    };
    let tags = match input.tags.as_deref() {
        None => None,
        Some(raw) => Some(normalize_tags(raw, MAX_TAGS_COUNT)?),
    };

    let ctx = TxContext::read_write(
        auth.user_id,
        auth.actor.clone(),
        Some(reason),
        deps.pools.default_statement_timeout_ms(),
    );

    // Update mode (`id` provided)
    if let Some(id) = parse_opt_uuid(input.id.as_deref(), "id")? {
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

        if (clear_starts_on && starts_on.is_some())
            || (clear_ends_on && ends_on.is_some())
            || (clear_external_key && external_key.is_some())
        {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "A field cannot be both set and included in `clear_fields`.",
            ));
        }

        let has_mutation = input.title.is_some()
            || input.body.is_some()
            || tags.is_some()
            || starts_on.is_some()
            || ends_on.is_some()
            || external_key.is_some()
            || !clear.is_empty();
        if !has_mutation {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Provide at least one field to update or include `clear_fields`.",
            ));
        }

        let title = input.title;
        let body = input.body;

        let out = deps
            .pools
            .with_user_tx(&ctx, move |tx| {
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
                        let changed = version > expected_version;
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

        return json_success(&out);
    }

    // Create / Upsert mode (`id` omitted)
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

    let create_circles: Vec<(String, CircleLinkAccess)> = match input.circles {
        None => Vec::new(),
        Some(raw) => {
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
            out
        }
    };

    let create_co_owners: Vec<String> = match input.co_owners {
        None => Vec::new(),
        Some(raw) => {
            if raw.len() > MAX_CREATE_CO_OWNERS {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!("Too many `co_owners`: maximum is {MAX_CREATE_CO_OWNERS}."),
                ));
            }
            let mut out = Vec::with_capacity(raw.len());
            for m in raw {
                let norm = normalize_member_role(&m, "co_owners")?;
                if norm != auth.db_role.as_str() {
                    out.push(norm);
                }
            }
            out.sort();
            out.dedup();
            out
        }
    };

    let Some(title) = input.title else {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`title` is required when creating a new item.",
        ));
    };
    let body = input.body.unwrap_or_default();
    let tags = tags.unwrap_or_default();

    let out = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                let (item_id, row_out, created) = if let Some(ext_key) = external_key {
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

                // Apply optional create-only ACLs (`co_owners` and `circles`) strictly on new item creation.
                if created {
                    for co_owner in &create_co_owners {
                        let co_owner_id: Option<Uuid> =
                            sqlx::query_scalar("SELECT context.resolve_user_id($1)")
                                .bind(co_owner)
                                .fetch_one(&mut **tx)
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
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                    }

                    for (circle_name, access) in &create_circles {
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
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                    }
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
    match input.action {
        ManageItemAction::Archive => {
            if input.target_space.is_some() || input.confirm_share_secret.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`target_space` and `confirm_share_secret` are only valid for `action: \"move_space\"`.",
                ));
            }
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
            if input.ids.is_some()
                || input.target_space.is_some()
                || input.confirm_share_secret.is_some()
            {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`ids`, `target_space`, and `confirm_share_secret` are not valid for `action: \"restore\"`.",
                ));
            }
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
            if input.ids.is_some() || input.file_id.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`ids` and `file_id` are not valid for `action: \"move_space\"`.",
                ));
            }
            let id = input.id.ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`id` is required for `action: \"move_space\"`.",
                )
            })?;
            let expected_version = input.expected_version.ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`expected_version` is required for `action: \"move_space\"`.",
                )
            })?;
            let target_space = input.target_space.ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`target_space` is required for `action: \"move_space\"`.",
                )
            })?;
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
    let expected_version = input.expected_version;

    let ctx = TxContext::read_write(
        auth.user_id,
        auth.actor.clone(),
        Some(reason),
        deps.pools.default_statement_timeout_ms(),
    );

    let out = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                // Q1: Check item visibility & owner access FIRST (plain SELECT avoids FOR UPDATE filtering read-only users).
                let access_check = sqlx::query(
                    "SELECT context.my_item_access(id) AS my_access
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let my_access: i16 = access_check.get("my_access");
                if my_access < 3 {
                    return Err(AppError::tool(
                        McpErrorCode::OwnerAccessRequired,
                        "Only a document owner can move an item to another space.",
                    ));
                }

                // Q1b: Canonical lock order - lock target circle FOR SHARE (if it is a circle) BEFORE locking context.items FOR UPDATE
                // (prevents AB-BA deadlock with circle_members delete triggers that lock circles -> items).
                let _ = sqlx::query(
                    "SELECT 1 FROM context.circles WHERE name = $1 FOR SHARE",
                )
                .bind(&target_space)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                // Q1c: Lock row FOR UPDATE & check current space, version, archive status, and vault USAGE
                let row = sqlx::query(
                    "SELECT
                       space, title, version, archived_at, updated_at, updated_by,
                       pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault
                     FROM context.items
                     WHERE id = $1::uuid
                     FOR UPDATE",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let from_space: String = row.get("space");
                let title: String = row.get("title");
                let current_version: i32 = row.get("version");
                let archived_at: Option<DateTime<Utc>> = row.get("archived_at");
                let updated_at: DateTime<Utc> = row.get("updated_at");
                let updated_by: String = row.get("updated_by");
                let can_access_vault: bool = row.get("can_access_vault");

                if archived_at.is_some() {
                    return Err(AppError::tool(
                        McpErrorCode::ItemArchived,
                        "Item is archived and cannot be moved.",
                    ));
                }
                if current_version != expected_version {
                    return Err(AppError::tool_with_details(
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
                    ));
                }

                // Short-circuit no-op if already in target space
                if from_space == target_space {
                    return Ok(MoveItemSpaceOutput {
                        id: item_id,
                        title,
                        from_space,
                        to_space: target_space,
                        version: current_version,
                        changed: false,
                        audit_redaction: "none",
                        attached_file_count: None,
                        has_attached_secret: None,
                        updated_at,
                    });
                }

                // Pre-commit secret gate BEFORE modifying context.items!
                let (has_secret, attached_file_count) = if can_access_vault {
                    let has_sec: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM vault.secrets WHERE item_id = $1::uuid)",
                    )
                    .bind(item_id)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    if has_sec && !confirm_share_secret {
                        return Err(AppError::tool_with_details(
                            McpErrorCode::SecretShareConfirmationRequired,
                            format!(
                                "This item has an attached `vault.secrets` entry. Moving it from `{from_space}` to `{target_space}` will immediately change RLS visibility of its secret for members of `{target_space}`. Confirm with the user and retry with `confirm_share_secret: true`."
                            ),
                            json!({
                                "id": item_id,
                                "from_space": from_space,
                                "to_space": target_space,
                                "has_secret": true,
                            }),
                        ));
                    }

                    let file_cnt: i32 = sqlx::query_scalar(
                        "SELECT COUNT(*)::integer FROM vault.active_files WHERE item_id = $1::uuid",
                    )
                    .bind(item_id)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    (Some(has_sec), Some(file_cnt))
                } else {
                    (None, None)
                };

                // Q2: Perform move (RLS WITH CHECK validates membership in space_<target_space>)
                let moved = sqlx::query(
                    "UPDATE context.items
                     SET space = $2
                     WHERE id = $1::uuid
                       AND version = $3::integer
                       AND archived_at IS NULL
                     RETURNING id, space, title, version, updated_at",
                )
                .bind(item_id)
                .bind(&target_space)
                .bind(expected_version)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let to_space: String = moved.get("space");
                let to_is_circle: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM context.circles WHERE name = $1)",
                )
                .bind(&to_space)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let audit_redaction = if to_is_circle {
                    "old_data_redacted"
                } else {
                    "new_data_redacted"
                };

                Ok(MoveItemSpaceOutput {
                    id: moved.get("id"),
                    title: moved.get("title"),
                    from_space,
                    to_space,
                    version: moved.get("version"),
                    changed: true,
                    audit_redaction,
                    attached_file_count,
                    has_attached_secret: has_secret,
                    updated_at: moved.get("updated_at"),
                })
            })
        })
        .await?;

    json_success(&out)
}

// ============================================================================
// 6. archive_item (soft-archives item OR file)
// ============================================================================

async fn archive_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ArchiveItemInput,
) -> Result<CallToolResult, AppError> {
    let reason = validate_reason(&input.reason)?;

    let ctx = TxContext::read_write(
        auth.user_id,
        auth.actor.clone(),
        Some(reason),
        deps.pools.default_statement_timeout_ms(),
    );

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

        let out = deps
            .pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    // Plain SELECT first so non-owner / invisible rows stay indistinguishable (zero existence oracle).
                    let rows = sqlx::query(
                        "SELECT id, archived_at IS NOT NULL AS is_archived,
                                context.my_item_access(id) AS my_access
                         FROM context.items
                         WHERE id = ANY($1::uuid[])
                         ORDER BY id ASC",
                    )
                    .bind(&requested_ids)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let mut visible_by_id: HashMap<Uuid, (bool, i16)> =
                        HashMap::with_capacity(rows.len());
                    for r in rows {
                        visible_by_id
                            .insert(r.get("id"), (r.get("is_archived"), r.get("my_access")));
                    }

                    let mut owner_active_ids = Vec::new();
                    let mut already_archived_ids = Vec::new();
                    let mut skipped_ids = Vec::new();

                    for &id in &requested_ids {
                        match visible_by_id.get(&id) {
                            Some(&(is_archived, 3)) => {
                                if is_archived {
                                    already_archived_ids.push(id);
                                } else {
                                    owner_active_ids.push(id);
                                }
                            }
                            _ => skipped_ids.push(id),
                        }
                    }

                    let mut archived_ids = Vec::new();
                    if !owner_active_ids.is_empty() {
                        // Lock and archive strictly in canonical `ORDER BY id ASC` order to prevent deadlocks.
                        let updated_ids: Vec<Uuid> = sqlx::query_scalar(
                            "WITH locked AS (
                               SELECT id
                               FROM context.items
                               WHERE id = ANY($1::uuid[])
                                 AND archived_at IS NULL
                                 AND context.my_item_access(id) = 3
                               ORDER BY id ASC
                               FOR UPDATE
                             )
                             UPDATE context.items i
                             SET archived_at = now()
                             FROM locked
                             WHERE i.id = locked.id
                             RETURNING i.id",
                        )
                        .bind(&owner_active_ids)
                        .fetch_all(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        let updated_set: HashSet<Uuid> = updated_ids.iter().copied().collect();
                        archived_ids = updated_ids;

                        // Re-classify any row missed due to a concurrent archive or ownership change.
                        let missed: Vec<Uuid> = owner_active_ids
                            .into_iter()
                            .filter(|id| !updated_set.contains(id))
                            .collect();
                        if !missed.is_empty() {
                            let recheck_rows = sqlx::query(
                                "SELECT id, archived_at IS NOT NULL AS is_archived,
                                        context.my_item_access(id) AS my_access
                                 FROM context.items
                                 WHERE id = ANY($1::uuid[])",
                            )
                            .bind(&missed)
                            .fetch_all(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;

                            let mut recheck_map: HashMap<Uuid, (bool, i16)> =
                                HashMap::with_capacity(recheck_rows.len());
                            for r in recheck_rows {
                                recheck_map.insert(
                                    r.get("id"),
                                    (r.get("is_archived"), r.get("my_access")),
                                );
                            }
                            for id in missed {
                                match recheck_map.get(&id) {
                                    Some(&(true, 3)) => already_archived_ids.push(id),
                                    _ => skipped_ids.push(id),
                                }
                            }
                        }
                    }

                    archived_ids.sort();
                    already_archived_ids.sort();
                    skipped_ids.sort();

                    Ok(BulkArchiveOutput {
                        outcome: "bulk_archived",
                        archived_ids,
                        already_archived_ids,
                        skipped_ids,
                    })
                })
            })
            .await?;

        return json_success(&out);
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
                    let has_vault: bool = sqlx::query_scalar(
                        "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                    )
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    if !has_vault {
                        return Err(AppError::tool(
                            McpErrorCode::VaultAccessDenied,
                            "Your account does not have vault access to archive files.",
                        ));
                    }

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

    let out = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                let updated = sqlx::query(
                    "UPDATE context.items
                     SET archived_at = now()
                     WHERE id = $1::uuid
                       AND version = $2::integer
                       AND archived_at IS NULL
                     RETURNING id, space, title, version, archived_at",
                )
                .bind(item_id)
                .bind(expected_version)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if let Some(row) = updated {
                    return Ok(ArchiveItemOutput {
                        target: "item",
                        id: row.get("id"),
                        item_id: None,
                        space: Some(row.get("space")),
                        title: Some(row.get("title")),
                        filename: None,
                        version: Some(row.get("version")),
                        archived: true,
                        changed: true,
                        archived_at: row.get("archived_at"),
                    });
                }

                let existing = sqlx::query(
                    "SELECT id, space, title, version, archived_at, updated_at, updated_by,
                            context.my_item_access(id) AS my_access
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                match existing {
                    None => Err(AppError::tool(McpErrorCode::NotFound, "Item not found.")),
                    Some(row) => {
                        let my_access: i16 = row.get("my_access");
                        if my_access < 3 {
                            return Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only a document owner can archive an item.",
                            ));
                        }
                        let archived_at: Option<DateTime<Utc>> = row.get("archived_at");
                        if let Some(ts) = archived_at {
                            return Ok(ArchiveItemOutput {
                                target: "item",
                                id: row.get("id"),
                                item_id: None,
                                space: Some(row.get("space")),
                                title: Some(row.get("title")),
                                filename: None,
                                version: Some(row.get("version")),
                                archived: true,
                                changed: false,
                                archived_at: ts,
                            });
                        }
                        let current_version: i32 = row.get("version");
                        let updated_by: String = row.get("updated_by");
                        let updated_at: DateTime<Utc> = row.get("updated_at");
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

// ============================================================================
// 6b. restore_item (restores soft-archived item OR file)
// ============================================================================

async fn restore_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: RestoreItemInput,
) -> Result<CallToolResult, AppError> {
    let reason = validate_reason(&input.reason)?;
    let opt_item_id = parse_opt_uuid(input.id.as_deref(), "id")?;
    let opt_file_id = parse_opt_uuid(input.file_id.as_deref(), "file_id")?;

    let ctx = TxContext::read_write(
        auth.user_id,
        auth.actor.clone(),
        Some(reason),
        deps.pools.default_statement_timeout_ms(),
    );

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
                        let has_vault: bool = sqlx::query_scalar(
                            "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                        )
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                        if !has_vault {
                            return Err(AppError::tool(
                                McpErrorCode::VaultAccessDenied,
                                "Your account does not have vault access to restore files.",
                            ));
                        }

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
                             WHERE f.id = $1::uuid",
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
                        let locked_active: Option<bool> = sqlx::query_scalar(
                            "SELECT archived_at IS NULL
                             FROM context.items
                             WHERE id = $1::uuid
                             FOR SHARE",
                        )
                        .bind(item_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        match locked_active {
                            Some(true) => {}
                            Some(false) => {
                                return Err(AppError::tool(
                                    McpErrorCode::ItemArchived,
                                    "Cannot restore a file while its parent item is archived; restore the item first.",
                                ));
                            }
                            None => {
                                return Err(AppError::tool(
                                    McpErrorCode::WriteAccessDenied,
                                    "Write access to this item is no longer available.",
                                ));
                            }
                        }

                        let updated = sqlx::query(
                            "UPDATE vault.files
                             SET archived_at = NULL
                             WHERE id = $1::uuid
                               AND archived_at IS NOT NULL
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

            let out = deps
                .pools
                .with_user_tx(&ctx, move |tx| {
                    Box::pin(async move {
                        let existing = sqlx::query(
                            "SELECT id, space, title, version, archived_at, updated_at, updated_by,
                                    context.my_item_access(id) AS my_access
                             FROM context.items
                             WHERE id = $1::uuid",
                        )
                        .bind(item_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                        let my_access: i16 = existing.get("my_access");
                        if my_access < 3 {
                            return Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only a document owner can restore an item.",
                            ));
                        }

                        let archived_at: Option<DateTime<Utc>> = existing.get("archived_at");
                        if archived_at.is_none() {
                            return Ok(RestoreItemOutput {
                                target: "item",
                                id: existing.get("id"),
                                item_id: None,
                                space: Some(existing.get("space")),
                                title: Some(existing.get("title")),
                                filename: None,
                                version: Some(existing.get("version")),
                                archived: false,
                                changed: false,
                            });
                        }

                        let current_version: i32 = existing.get("version");
                        if current_version != expected_version {
                            let updated_by: String = existing.get("updated_by");
                            let updated_at: DateTime<Utc> = existing.get("updated_at");
                            return Err(AppError::tool_with_details(
                                McpErrorCode::VersionConflict,
                                format!(
                                    "Item was modified concurrently (expected v{expected_version}, current v{current_version}). Call `get_item(include_archived=true)` to reload before retrying."
                                ),
                                json!({
                                    "expected_version": expected_version,
                                    "current_version": current_version,
                                    "updated_by": updated_by,
                                    "updated_at": updated_at,
                                }),
                            ));
                        }

                        let updated = sqlx::query(
                            "UPDATE context.items
                             SET archived_at = NULL
                             WHERE id = $1::uuid
                               AND version = $2::integer
                               AND archived_at IS NOT NULL
                             RETURNING id, space, title, version",
                        )
                        .bind(item_id)
                        .bind(expected_version)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        if let Some(row) = updated {
                            return Ok(RestoreItemOutput {
                                target: "item",
                                id: row.get("id"),
                                item_id: None,
                                space: Some(row.get("space")),
                                title: Some(row.get("title")),
                                filename: None,
                                version: Some(row.get("version")),
                                archived: false,
                                changed: true,
                            });
                        }

                        // Diagnostic re-check on concurrent modification
                        let recheck = sqlx::query(
                            "SELECT id, space, title, version, archived_at, updated_at, updated_by,
                                    context.my_item_access(id) AS my_access
                             FROM context.items
                             WHERE id = $1::uuid",
                        )
                        .bind(item_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        match recheck {
                            None => Err(AppError::tool(McpErrorCode::NotFound, "Item not found.")),
                            Some(row) => {
                                let acc: i16 = row.get("my_access");
                                if acc < 3 {
                                    return Err(AppError::tool(
                                        McpErrorCode::OwnerAccessRequired,
                                        "Only a document owner can restore an item.",
                                    ));
                                }
                                let arch: Option<DateTime<Utc>> = row.get("archived_at");
                                if arch.is_none() {
                                    return Ok(RestoreItemOutput {
                                        target: "item",
                                        id: row.get("id"),
                                        item_id: None,
                                        space: Some(row.get("space")),
                                        title: Some(row.get("title")),
                                        filename: None,
                                        version: Some(row.get("version")),
                                        archived: false,
                                        changed: false,
                                    });
                                }
                                let cur_ver: i32 = row.get("version");
                                let upd_by: String = row.get("updated_by");
                                let upd_at: DateTime<Utc> = row.get("updated_at");
                                Err(AppError::tool_with_details(
                                    McpErrorCode::VersionConflict,
                                    format!(
                                        "Item was modified concurrently (expected v{expected_version}, current v{cur_ver}). Call `get_item(include_archived=true)` to reload before retrying."
                                    ),
                                    json!({
                                        "expected_version": expected_version,
                                        "current_version": cur_ver,
                                        "updated_by": upd_by,
                                        "updated_at": upd_at,
                                    }),
                                ))
                            }
                        }
                    })
                })
                .await?;

            json_success(&out)
        }
    }
}

// ============================================================================
// 7. get_file
// ============================================================================

struct FileQueryMeta {
    raw: RawFileRow,
    space: String,
    item_title: String,
    item_archived: bool,
}

pub async fn get_file(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetFileInput,
) -> Result<CallToolResult, AppError> {
    let file_id = parse_uuid(&input.file_id, "file_id")?;
    let want_inline = input.inline_image.unwrap_or(false);

    let ctx = TxContext::read_only(
        auth.user_id,
        auth.actor.clone(),
        deps.pools.default_statement_timeout_ms(),
    );

    let meta = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                let has_vault: bool = sqlx::query_scalar(
                    "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if !has_vault {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account does not have vault access to read files.",
                    ));
                }

                let row = sqlx::query(
                    "SELECT
                       f.id, f.item_id, i.space, i.title AS item_title,
                       (i.archived_at IS NOT NULL) AS item_archived,
                       f.filename, f.description, f.mime_type, f.external_uri,
                       f.has_data, f.size_bytes, f.checksum, f.created_by, f.created_at
                     FROM vault.active_files f
                     JOIN context.items i ON i.id = f.item_id
                     WHERE f.id = $1::uuid",
                )
                .bind(file_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "File not found."))?;

                Ok(FileQueryMeta {
                    raw: RawFileRow {
                        id: row.get("id"),
                        item_id: row.get("item_id"),
                        filename: row.get("filename"),
                        description: row.get("description"),
                        mime_type: row.get("mime_type"),
                        external_uri: row.get("external_uri"),
                        has_data: row.get("has_data"),
                        size_bytes: row.get("size_bytes"),
                        checksum: row.get("checksum"),
                        created_by: row.get("created_by"),
                        created_at: row.get("created_at"),
                    },
                    space: row.get("space"),
                    item_title: row.get("item_title"),
                    item_archived: row.get("item_archived"),
                })
            })
        })
        .await?;

    let storage = classify_file_storage(meta.raw.has_data, meta.raw.external_uri.as_deref());
    let size_bytes = resolve_file_size(
        deps.blobs.as_ref(),
        meta.raw.size_bytes,
        meta.raw.external_uri.as_deref(),
    )
    .await;

    let (download_url, download_expires_at) = match storage {
        FileStorageKind::Blob | FileStorageKind::Inline => {
            let (tok, exp) = deps.caps.mint_download(
                file_id,
                auth.user_id,
                auth.db_role.clone(),
                auth.actor.clone(),
            )?;
            let url = format!("{}/f/{tok}", deps.config.server.public_base_url_trimmed());
            (Some(url), Some(exp))
        }
        FileStorageKind::External => (None, None),
    };

    let mut inline_block: Option<ContentBlock> = None;
    let mut skipped_reason: Option<&'static str> = None;

    if want_inline {
        let max_bytes = deps.config.files.max_inline_image_bytes;
        if !deps.config.files.allow_inline_images {
            skipped_reason = Some("disabled_by_config");
        } else if !INLINE_IMAGE_MIME_TYPES.contains(&meta.raw.mime_type.as_str()) {
            skipped_reason = Some("mime_not_inlineable");
        } else if size_bytes.is_some_and(|sz| sz > max_bytes as u64) {
            skipped_reason = Some("exceeds_inline_image_limit");
        } else {
            let bytes_opt: Option<Vec<u8>> = match storage {
                FileStorageKind::Blob => {
                    if let Some(hex) = meta
                        .raw
                        .external_uri
                        .as_deref()
                        .and_then(parse_blob_sha256_uri)
                    {
                        let range = deps.blobs.open_range(hex, 0, None).await?;
                        if range.total_size > max_bytes as u64 {
                            skipped_reason = Some("exceeds_inline_image_limit");
                            None
                        } else {
                            let mut buf = Vec::with_capacity(range.total_size as usize);
                            let mut limited = range.reader.take((max_bytes as u64) + 1);
                            limited.read_to_end(&mut buf).await.map_err(AppError::Io)?;
                            if buf.len() > max_bytes {
                                skipped_reason = Some("exceeds_inline_image_limit");
                                None
                            } else {
                                Some(buf)
                            }
                        }
                    } else {
                        skipped_reason = Some("unavailable");
                        None
                    }
                }
                FileStorageKind::Inline => {
                    // Use dedicated 2-conn legacy BYTEA pool (`idle_timeout = 30s`)
                    let file_ctx = TxContext::read_only(
                        auth.user_id,
                        auth.actor.clone(),
                        deps.pools.file_statement_timeout_ms(),
                    );
                    let cap_i32 = max_bytes.min(i32::MAX as usize) as i32;
                    let data: Option<Vec<u8>> = deps
                        .pools
                        .with_file_user_tx(&file_ctx, move |tx| {
                            Box::pin(async move {
                                sqlx::query_scalar(
                                    "SELECT data
                                     FROM vault.files
                                     WHERE id = $1::uuid
                                       AND archived_at IS NULL
                                       AND data IS NOT NULL
                                       AND octet_length(data) <= $2::integer",
                                )
                                .bind(file_id)
                                .bind(cap_i32)
                                .fetch_optional(&mut **tx)
                                .await
                                .map_err(AppError::from_sqlx)
                            })
                        })
                        .await?;
                    if data.is_none() {
                        skipped_reason = Some("exceeds_inline_image_limit");
                    }
                    data
                }
                FileStorageKind::External => {
                    skipped_reason = Some("external_uri_only");
                    None
                }
            };

            if let Some(bytes) = bytes_opt {
                let encoded = BASE64_STANDARD.encode(&bytes);
                inline_block = Some(ContentBlock::image(encoded, meta.raw.mime_type.clone()));
            }
        }
    }

    let output = GetFileOutput {
        file: FileLinkInfo {
            id: meta.raw.id,
            item_id: meta.raw.item_id,
            filename: meta.raw.filename,
            description: meta.raw.description,
            mime_type: meta.raw.mime_type,
            storage,
            size_bytes,
            checksum: meta.raw.checksum,
            external_uri: meta.raw.external_uri,
            created_by: meta.raw.created_by,
            created_at: meta.raw.created_at,
        },
        space: meta.space,
        item_title: meta.item_title,
        item_archived: meta.item_archived,
        download_url,
        download_expires_at,
        inline_image_included: inline_block.is_some(),
        inline_image_skipped_reason: skipped_reason,
    };

    let json_text = serde_json::to_string(&output).map_err(|e| AppError::Internal(e.into()))?;
    let mut blocks = vec![ContentBlock::text(json_text)];
    if let Some(img) = inline_block {
        blocks.push(img);
    }
    Ok(CallToolResult::success(blocks))
}

// ============================================================================
// 8. create_upload_link
// ============================================================================

pub async fn create_upload_link(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: CreateUploadLinkInput,
) -> Result<CallToolResult, AppError> {
    let description = input.description.unwrap_or_default().trim().to_string();
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`description` exceeds maximum length of {MAX_DESCRIPTION_CHARS} characters."),
        ));
    }
    let reason = validate_opt_reason(input.reason.as_deref())?;
    let item_id = parse_uuid(&input.item_id, "item_id")?;
    let replace_file_id = parse_opt_uuid(input.replace_file_id.as_deref(), "replace_file_id")?;

    let ctx = TxContext::read_only(
        auth.user_id,
        auth.actor.clone(),
        deps.pools.default_statement_timeout_ms(),
    );

    let (space, item_title, replacing_file) = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                // Q1: Active item visibility + write ACL + vault schema USAGE check FIRST (never call has_table_privilege before USAGE!)
                let item_row = sqlx::query(
                    "SELECT
                       id, space, title,
                       context.my_item_access(id) AS my_access,
                       pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS has_vault_usage
                     FROM context.active_items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| {
                    AppError::tool(McpErrorCode::NotFound, "Active item not found.")
                })?;

                let my_access: i16 = item_row.get("my_access");
                if my_access < 2 {
                    return Err(AppError::tool(
                        McpErrorCode::WriteAccessDenied,
                        "You only have read access to this item and cannot upload files to it.",
                    ));
                }

                let has_vault_usage: bool = item_row.get("has_vault_usage");
                if !has_vault_usage {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account does not have vault access to upload files.",
                    ));
                }

                // Q2: Verify vault.files table privileges (safe now that vault USAGE is confirmed)
                let priv_row = sqlx::query(
                    "SELECT
                       pg_catalog.has_table_privilege(current_user, 'vault.files', 'INSERT') AS can_insert,
                       pg_catalog.has_table_privilege(current_user, 'vault.files', 'UPDATE') AS can_update",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let can_insert: bool = priv_row.get("can_insert");
                let can_update: bool = priv_row.get("can_update");
                if !can_insert || (replace_file_id.is_some() && !can_update) {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account lacks required `vault.files` write privileges.",
                    ));
                }

                // Q3: Optional replacement target must be an active file on the exact same item
                let replacing = if let Some(rep_id) = replace_file_id {
                    let rf = sqlx::query(
                        "SELECT id, filename, mime_type
                         FROM vault.active_files
                         WHERE id = $1::uuid AND item_id = $2::uuid",
                    )
                    .bind(rep_id)
                    .bind(item_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .ok_or_else(|| {
                        AppError::tool(
                            McpErrorCode::NotFound,
                            "Replacement target `replace_file_id` was not found on this item.",
                        )
                    })?;

                    Some(ReplacingFileInfo {
                        id: rf.get("id"),
                        filename: rf.get("filename"),
                        mime_type: rf.get("mime_type"),
                    })
                } else {
                    None
                };

                Ok((
                    item_row.get::<String, _>("space"),
                    item_row.get::<String, _>("title"),
                    replacing,
                ))
            })
        })
        .await?;

    let (token, expires_at) = deps.caps.mint_upload(MintUploadRequest {
        item_id,
        item_title: item_title.clone(),
        space: space.clone(),
        user_id: auth.user_id,
        db_role: auth.db_role.clone(),
        actor: auth.actor.clone(),
        description,
        target: match replace_file_id {
            Some(file_id) => UploadTarget::ReplaceExisting { file_id },
            None => UploadTarget::AttachNew,
        },
        reason: if reason.is_empty() {
            "mobile file upload".to_string()
        } else {
            reason
        },
    })?;

    let output = CreateUploadLinkOutput {
        upload_url: format!("{}/u/{token}", deps.config.server.public_base_url_trimmed()),
        raw_upload_url: format!(
            "{}/u/{token}/raw",
            deps.config.server.public_base_url_trimmed()
        ),
        expires_at,
        ttl_secs: deps.config.files.upload_ttl_secs,
        item_id,
        item_title,
        space,
        replacing_file,
        max_bytes: deps.config.files.max_blob_bytes,
        accepted_types: ACCEPTED_UPLOAD_MIME_TYPES,
    };

    json_success(&output)
}

// ============================================================================
// 8b. upload_file
// ============================================================================

pub async fn upload_file(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: UploadFileInput,
) -> Result<CallToolResult, AppError> {
    let item_id = parse_uuid(&input.item_id, "item_id")?;
    let replace_file_id = parse_opt_uuid(input.replace_file_id.as_deref(), "replace_file_id")?;
    let filename = validate_upload_filename(&input.filename)?;
    let reason = validate_reason(&input.reason)?;

    let description = input.description.unwrap_or_default().trim().to_string();
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`description` exceeds maximum length of {MAX_DESCRIPTION_CHARS} characters."),
        ));
    }

    let mime_type = input
        .mime_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let max_blob_usize = usize::try_from(deps.config.files.max_blob_bytes).unwrap_or(usize::MAX);
    let max_direct_bytes = deps
        .config
        .files
        .max_direct_upload_bytes
        .min(max_blob_usize);

    let (bytes, is_text) = decode_upload_content(
        input.content_text.as_deref(),
        input.content_base64.as_deref(),
        max_direct_bytes,
    )?;

    let uploaded = store_direct_upload(
        &deps.pools,
        &deps.blobs,
        &deps.config.files,
        auth,
        DirectUploadRequest {
            item_id,
            filename,
            bytes,
            mime_type,
            is_text,
            description,
            replace_file_id,
            reason,
        },
    )
    .await?;

    let output = UploadFileOutput {
        file: uploaded.to_file_link_info(),
        space: uploaded.space,
        replaced_file_id: uploaded.replaced_file_id,
    };

    json_success(&output)
}

// ============================================================================
// 9. get_secret
// ============================================================================

enum SecretLookup {
    ById(Uuid),
    ByExternalKey { space: String, external_key: String },
}

pub async fn get_secret(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetSecretInput,
) -> Result<CallToolResult, AppError> {
    if !deps.config.server.allow_secrets {
        return Err(AppError::tool(
            McpErrorCode::VaultAccessDenied,
            "Vault secret tools are disabled on this server.",
        ));
    }

    let parsed_id = parse_opt_uuid(input.id.as_deref(), "id")?;
    let lookup = match (
        parsed_id,
        input.space.as_deref(),
        input.external_key.as_deref(),
    ) {
        (Some(id), None, None) => SecretLookup::ById(id),
        (None, Some(sp), Some(ext)) => SecretLookup::ByExternalKey {
            space: normalize_space(sp)?,
            external_key: validate_external_key(ext)?,
        },
        _ => {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Provide either `id`, or both `space` and `external_key`.",
            ));
        }
    };

    let requested_version = input.version;
    if let Some(ver) = requested_version
        && ver < 1
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`version` must be >= 1.",
        ));
    }
    let raw_reason = validate_opt_reason(input.reason.as_deref())?;
    let reason = if raw_reason.is_empty() {
        "mcp get_secret".to_string()
    } else {
        raw_reason
    };

    let ctx = TxContext::read_write(
        auth.user_id,
        auth.actor.clone(),
        Some(reason),
        deps.pools.default_statement_timeout_ms(),
    );

    let output = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                // Q1: Check schema USAGE first (never call has_table_privilege before USAGE!).
                let has_vault_usage: bool = sqlx::query_scalar(
                    "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if !has_vault_usage {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account does not have vault access.",
                    ));
                }

                // Q2: Verify SELECT privilege on vault.secrets (and vault.secret_versions).
                let priv_row = sqlx::query(
                    "SELECT
                       pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'SELECT') AS can_select_secrets,
                       pg_catalog.has_table_privilege(current_user, 'vault.secret_versions', 'SELECT') AS can_select_versions",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                let can_select_secrets: bool = priv_row.get("can_select_secrets");
                let can_select_versions: bool = priv_row.get("can_select_versions");
                if !can_select_secrets || (requested_version.is_some() && !can_select_versions) {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account lacks `vault.secrets` read privilege.",
                    ));
                }

                // Q3: Fetch current secret joined with context.items (native space_<name> RLS enforced).
                let row = match lookup {
                    SecretLookup::ById(id) => {
                        sqlx::query(
                            "SELECT i.id, i.space, i.title, i.ends_on,
                                    s.version, s.data, s.updated_at, s.updated_by
                             FROM context.items i
                             JOIN vault.secrets s ON s.item_id = i.id
                             WHERE i.id = $1::uuid",
                        )
                        .bind(id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                    }
                    SecretLookup::ByExternalKey {
                        space,
                        external_key,
                    } => {
                        sqlx::query(
                            "SELECT i.id, i.space, i.title, i.ends_on,
                                    s.version, s.data, s.updated_at, s.updated_by
                             FROM context.items i
                             JOIN vault.secrets s ON s.item_id = i.id
                             WHERE i.space = $1 AND i.external_key = $2 AND i.archived_at IS NULL",
                        )
                        .bind(space)
                        .bind(external_key)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                    }
                }
                .ok_or_else(|| {
                    AppError::tool(McpErrorCode::NotFound, "Secret not found for this item.")
                })?;

                let item_id: Uuid = row.get("id");
                let latest_version: i32 = row.get("version");
                let versions_available: Vec<i32> = if can_select_versions {
                    sqlx::query_scalar(
                        "SELECT version
                         FROM vault.secret_versions
                         WHERE item_id = $1::uuid
                         ORDER BY version ASC",
                    )
                    .bind(item_id)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                } else {
                    Vec::new()
                };

                let out = if let Some(req_ver) = requested_version {
                    let ver_row = sqlx::query(
                        "SELECT version, space, data, changed_at, changed_by, actor_app, change_reason, changed_fields
                         FROM vault.secret_versions
                         WHERE item_id = $1::uuid AND version = $2::integer",
                    )
                    .bind(item_id)
                    .bind(req_ver)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .ok_or_else(|| {
                        AppError::tool(
                            McpErrorCode::NotFound,
                            "Requested secret version not found.",
                        )
                    })?;

                    GetSecretOutput {
                        item_id,
                        space: ver_row.get("space"),
                        title: row.get("title"),
                        ends_on: row.get("ends_on"),
                        version: ver_row.get("version"),
                        latest_version,
                        versions_available,
                        is_historical: true,
                        secret: ver_row.get("data"),
                        updated_at: ver_row.get("changed_at"),
                        updated_by: ver_row.get("changed_by"),
                        actor_app: ver_row.get("actor_app"),
                        change_reason: ver_row.get("change_reason"),
                        changed_fields: Some(ver_row.get("changed_fields")),
                    }
                } else {
                    GetSecretOutput {
                        item_id,
                        space: row.get("space"),
                        title: row.get("title"),
                        ends_on: row.get("ends_on"),
                        version: latest_version,
                        latest_version,
                        versions_available,
                        is_historical: false,
                        secret: row.get("data"),
                        updated_at: row.get("updated_at"),
                        updated_by: row.get("updated_by"),
                        actor_app: None,
                        change_reason: None,
                        changed_fields: None,
                    }
                };

                // Q4: Fail-closed atomic read audit inside the exact same transaction (key names ONLY!).
                let mut audit_keys: Vec<String> = out
                    .secret
                    .as_object()
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                audit_keys.sort();

                sqlx::query(
                    "SELECT vault.log_secret_read($1::uuid, $2::integer, $3::text, $4::text[])",
                )
                .bind(out.item_id)
                .bind(out.version)
                .bind(&out.space)
                .bind(&audit_keys)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                Ok(out)
            })
        })
        .await?;

    json_success(&output)
}

// ============================================================================
// 10. set_secret
// ============================================================================

pub async fn set_secret(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SetSecretInput,
) -> Result<CallToolResult, AppError> {
    if !deps.config.server.allow_secrets {
        return Err(AppError::tool(
            McpErrorCode::VaultAccessDenied,
            "Vault secret tools are disabled on this server.",
        ));
    }

    let item_id = parse_uuid(&input.id, "id")?;
    let expected_version = input.expected_version;
    if let Some(ver) = expected_version
        && ver < 1
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`expected_version` must be >= 1.",
        ));
    }
    let reason = validate_reason(&input.reason)?;
    if input.secret.is_empty() {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`secret` must be a non-empty JSON object.",
        ));
    }
    if input.secret.keys().any(|k| k.trim().is_empty()) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`secret` keys must be non-empty strings.",
        ));
    }

    let secret_value = serde_json::Value::Object(input.secret);
    let serialized_len = serde_json::to_vec(&secret_value)
        .map_err(|e| AppError::Internal(e.into()))?
        .len();
    if serialized_len > MAX_SECRET_BYTES {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`secret` exceeds maximum serialized size of {MAX_SECRET_BYTES} bytes."),
        ));
    }
    let merge = input.merge.unwrap_or(true);

    let ctx = TxContext::read_write(
        auth.user_id,
        auth.actor.clone(),
        Some(reason),
        deps.pools.default_statement_timeout_ms(),
    );

    let output = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                // Q1: Check schema USAGE first.
                let has_vault_usage: bool = sqlx::query_scalar(
                    "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if !has_vault_usage {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account does not have vault access.",
                    ));
                }

                // Q2: Check SELECT + INSERT + UPDATE privileges on vault.secrets.
                let priv_row = sqlx::query(
                    "SELECT
                       pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'SELECT') AS can_select,
                       pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'INSERT') AS can_insert,
                       pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'UPDATE') AS can_update",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                let can_select: bool = priv_row.get("can_select");
                let can_insert: bool = priv_row.get("can_insert");
                let can_update: bool = priv_row.get("can_update");
                if !can_select || !can_insert || !can_update {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account lacks required `vault.secrets` write privileges.",
                    ));
                }

                // Q3a: Plain SELECT first (FOR SHARE evaluates UPDATE RLS `my_item_access >= 2` and would
                // hide the row from read-only callers as NOT_FOUND instead of WRITE_ACCESS_DENIED).
                let item_row = sqlx::query(
                    "SELECT
                       archived_at IS NOT NULL AS is_archived,
                       context.my_item_access(id) AS my_access
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                match item_row {
                    None => {
                        return Err(AppError::tool(McpErrorCode::NotFound, "Item not found."));
                    }
                    Some(row) => {
                        let my_access: i16 = row.get("my_access");
                        if my_access < 2 {
                            return Err(AppError::tool(
                                McpErrorCode::WriteAccessDenied,
                                "You only have read access to this item and cannot modify its vault secret.",
                            ));
                        }
                        let is_archived: bool = row.get("is_archived");
                        if is_archived {
                            return Err(AppError::tool(
                                McpErrorCode::ItemArchived,
                                "Cannot set secrets on an archived item.",
                            ));
                        }
                    }
                }

                // Q3b: Now that write access is confirmed, lock parent item FOR SHARE against concurrent archive/space move.
                let locked_active: Option<bool> = sqlx::query_scalar(
                    "SELECT archived_at IS NULL
                     FROM context.items
                     WHERE id = $1::uuid
                     FOR SHARE",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                match locked_active {
                    Some(true) => {}
                    Some(false) => {
                        return Err(AppError::tool(
                            McpErrorCode::ItemArchived,
                            "Cannot set secrets on an archived item.",
                        ));
                    }
                    None => {
                        return Err(AppError::tool(
                            McpErrorCode::WriteAccessDenied,
                            "Write access to this item is no longer available.",
                        ));
                    }
                }

                // Q4: Lock existing secret row (if any) and enforce optional optimistic lock.
                let existing_version: Option<i32> = sqlx::query_scalar(
                    "SELECT version
                     FROM vault.secrets
                     WHERE item_id = $1::uuid
                     FOR UPDATE",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if let Some(expected) = expected_version {
                    match existing_version {
                        Some(current) if current == expected => {}
                        Some(current) => {
                            return Err(AppError::tool_with_details(
                                McpErrorCode::VersionConflict,
                                format!(
                                    "Secret version conflict: expected version {expected}, current version is {current}."
                                ),
                                json!({
                                    "expected_version": expected,
                                    "current_version": current,
                                }),
                            ));
                        }
                        None => {
                            return Err(AppError::tool_with_details(
                                McpErrorCode::VersionConflict,
                                format!(
                                    "Secret version conflict: expected version {expected}, but no secret exists yet (current version is 0)."
                                ),
                                json!({
                                    "expected_version": expected,
                                    "current_version": 0,
                                }),
                            ));
                        }
                    }
                }

                // Q5: Upsert vault.secrets (merge or replace); trigger snapshots vault.secret_versions
                // and logs key names ONLY in context.audit_log.
                let row = sqlx::query(
                    "INSERT INTO vault.secrets (item_id, data)
                     VALUES ($1::uuid, $2::jsonb)
                     ON CONFLICT (item_id) DO UPDATE
                       SET data = CASE WHEN $3 THEN vault.secrets.data || EXCLUDED.data ELSE EXCLUDED.data END
                     RETURNING
                       version,
                       updated_at,
                       updated_by,
                       ARRAY(SELECT k FROM jsonb_object_keys(data) AS k ORDER BY k) AS keys",
                )
                .bind(item_id)
                .bind(secret_value)
                .bind(merge)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let new_version: i32 = row.get("version");
                let (outcome, changed) = match existing_version {
                    None => ("created", true),
                    Some(prev) if new_version > prev => ("updated", true),
                    Some(_) => ("unchanged", false),
                };

                Ok(SetSecretOutput {
                    item_id,
                    version: new_version,
                    outcome,
                    changed,
                    keys: row.get("keys"),
                    merge,
                    updated_at: row.get("updated_at"),
                    updated_by: row.get("updated_by"),
                })
            })
        })
        .await?;

    json_success(&output)
}

// ============================================================================
// 11. Unified External Sources Tools
// ============================================================================

struct EnabledSources<'a> {
    state: &'a Arc<SourcesState>,
    sync: &'a Arc<SourceSyncEngine>,
    drafts: &'a Arc<SourceDraftStore>,
}

fn require_sources(deps: &ToolDeps) -> Result<EnabledSources<'_>, AppError> {
    let state = deps.sources.as_ref().ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            "Data sources are not enabled on this server.",
        )
    })?;
    let (Some(sync), Some(drafts)) = (state.sync.as_ref(), state.drafts.as_ref()) else {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Data sources are not enabled on this server.",
        ));
    };
    Ok(EnabledSources {
        state,
        sync,
        drafts,
    })
}

fn map_thread_member(m: EmailThreadMember) -> EmailSearchThreadMember {
    EmailSearchThreadMember {
        uid: m.uid,
        uidvalidity: m.uidvalidity,
        folder: m.folder,
        from: m.from,
        subject: m.subject,
        date: m
            .date
            .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true)),
        has_attachments: m.has_attachments,
        external_key: m.external_key,
        import_status: m.import_status.as_str(),
        existing_item_id: m.existing_item_id,
        existing_space: m.existing_space,
        matched: m.matched,
    }
}

fn map_feed_hit(h: EmailFeedHit) -> SourceSearchHit {
    let date = h
        .date
        .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true));
    match h.kind {
        SourceKind::Imap => SourceSearchHit {
            source_id: h.source_id,
            source_name: h.source_name,
            kind: "imap",
            external_key: h.external_key,
            import_status: h.import_status.as_str(),
            existing_item_id: h.existing_item_id,
            existing_space: h.existing_space,
            date,
            folder: Some(h.folder),
            uidvalidity: Some(h.uidvalidity),
            uid: Some(h.uid),
            from: Some(h.from),
            subject: Some(h.subject),
            message_id: h.message_id,
            size_bytes: Some(h.size_bytes),
            unseen: Some(h.unseen),
            has_attachments: Some(h.has_attachments),
            thread_id: h.thread_id,
            thread_count: Some(h.thread_count),
            thread_participants: h.thread_participants,
            thread_messages: h
                .thread_messages
                .into_iter()
                .map(map_thread_member)
                .collect(),
            document_id: None,
            title: None,
            correspondent: None,
            document_type: None,
            paperless_tags: None,
            original_file_name: None,
            external_uri: None,
            archive_serial_number: None,
        },
        SourceKind::Paperless => SourceSearchHit {
            source_id: h.source_id,
            source_name: h.source_name,
            kind: "paperless",
            external_key: h.external_key,
            import_status: h.import_status.as_str(),
            existing_item_id: h.existing_item_id,
            existing_space: h.existing_space,
            date,
            folder: None,
            uidvalidity: None,
            uid: None,
            from: None,
            subject: None,
            message_id: None,
            size_bytes: None,
            unseen: None,
            has_attachments: None,
            thread_id: None,
            thread_count: None,
            thread_participants: Vec::new(),
            thread_messages: Vec::new(),
            document_id: h.doc_id,
            title: Some(h.subject),
            correspondent: h.correspondent,
            document_type: h.document_type,
            paperless_tags: h.paperless_tags,
            original_file_name: h.original_file_name,
            external_uri: h.external_uri,
            archive_serial_number: h.archive_serial_number,
        },
    }
}

pub async fn search_sources(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SearchSourcesInput,
) -> Result<CallToolResult, AppError> {
    let enabled = require_sources(deps)?;
    let source_id = parse_opt_uuid(input.source_id.as_deref(), "source_id")?;
    let kind = match input.kind.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(SourceKind::parse_user_input(raw)?),
        _ => None,
    };
    let folder = match input.folder.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_imap_folder(raw)?,
        _ => String::new(),
    };
    let query = validate_imap_search_term(input.query.as_deref(), "query", MAX_QUERY_CHARS)?;
    let from = validate_imap_search_term(input.from.as_deref(), "from", 254)?;
    let since = parse_opt_imap_date_filter(input.since.as_deref(), "since")?;
    let before = parse_opt_imap_date_filter(input.before.as_deref(), "before")?;
    if let (Some(s), Some(b)) = (since, before)
        && s >= b
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`since` must be earlier than `before`.",
        ));
    }
    let status_filter = parse_email_status_filter(input.status.as_deref())?;
    let limit = input.limit.unwrap_or(15);
    if !(1..=30).contains(&limit) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`limit` must be between 1 and 30.",
        ));
    }

    let has_imap_only_filters =
        !folder.is_empty() || from.is_some() || since.is_some() || before.is_some();
    if has_imap_only_filters && kind == Some(SourceKind::Paperless) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`folder`, `from`, `since`, and `before` are only valid for IMAP sources.",
        ));
    }

    if let Some(sid) = source_id {
        let src = get_user_source(deps.pools.main_pool(), auth.user_id, sid)
            .await?
            .ok_or_else(|| {
                AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
            })?;

        if has_imap_only_filters && src.kind == SourceKind::Paperless {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "`folder`, `from`, `since`, and `before` are only valid for IMAP sources.",
            ));
        }

        if kind.is_some_and(|k| k != src.kind) {
            return json_success(&SearchSourcesOutput {
                source_id: Some(src.id),
                source_name: Some(src.name),
                folder: None,
                uidvalidity: None,
                total_matches: Some(0),
                returned: 0,
                sources: Vec::new(),
                items: Vec::new(),
            });
        }

        if src.kind == SourceKind::Imap {
            let req = ImapSearchRequest {
                folder,
                query,
                from,
                subject: None,
                since,
                before,
                unseen_only: false,
                limit: limit as usize,
            };
            let outcome = enabled.sync.search_source_emails(auth, sid, &req).await?;
            let pre_filter_hit_count = outcome.messages.len();
            let pre_filter_new_count = outcome
                .messages
                .iter()
                .filter(|h| h.import_status == EmailImportStatus::New)
                .count();

            let items: Vec<SourceSearchHit> = outcome
                .messages
                .into_iter()
                .filter(|h| status_filter.is_none_or(|st| h.import_status == st))
                .map(|h| SourceSearchHit {
                    source_id: outcome.source_id,
                    source_name: outcome.source_name.clone(),
                    kind: "imap",
                    external_key: h.external_key,
                    import_status: h.import_status.as_str(),
                    existing_item_id: h.existing_item_id,
                    existing_space: h.existing_space,
                    date: h
                        .date
                        .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true)),
                    folder: Some(outcome.folder.clone()),
                    uidvalidity: Some(outcome.uidvalidity),
                    uid: Some(h.uid),
                    from: Some(h.from),
                    subject: Some(h.subject),
                    message_id: h.message_id,
                    size_bytes: Some(h.size_bytes),
                    unseen: Some(h.unseen),
                    has_attachments: Some(h.has_attachments),
                    thread_id: h.thread_id,
                    thread_count: Some(h.thread_count),
                    thread_participants: h.thread_participants,
                    thread_messages: h
                        .thread_messages
                        .into_iter()
                        .map(map_thread_member)
                        .collect(),
                    document_id: None,
                    title: None,
                    correspondent: None,
                    document_type: None,
                    paperless_tags: None,
                    original_file_name: None,
                    external_uri: None,
                    archive_serial_number: None,
                })
                .collect();
            let returned = items.len();
            let sources = vec![SearchSourceStatus {
                source_id: outcome.source_id,
                source_name: outcome.source_name.clone(),
                kind: "imap",
                folder: outcome.folder.clone(),
                uidvalidity: outcome.uidvalidity,
                ok: true,
                error: None,
                hit_count: pre_filter_hit_count,
                new_count: pre_filter_new_count,
            }];

            return json_success(&SearchSourcesOutput {
                source_id: Some(outcome.source_id),
                source_name: Some(outcome.source_name),
                folder: Some(outcome.folder),
                uidvalidity: Some(outcome.uidvalidity),
                total_matches: Some(outcome.total_matches),
                returned,
                sources,
                items,
            });
        }
    }

    let effective_kind = if has_imap_only_filters {
        Some(SourceKind::Imap)
    } else {
        kind
    };
    let feed_req = EmailFeedRequest {
        source_id,
        kind: effective_kind,
        folder: (!folder.is_empty()).then_some(folder),
        query,
        from,
        subject: None,
        since,
        before,
        unseen_only: false,
        limit: limit as usize,
        refresh: false,
    };

    let outcome = enabled.sync.fetch_sources_feed(auth, &feed_req).await?;
    let sources: Vec<SearchSourceStatus> = outcome
        .sources
        .into_iter()
        .map(|s| SearchSourceStatus {
            source_id: s.source_id,
            source_name: s.source_name,
            kind: s.kind.as_str(),
            folder: s.folder,
            uidvalidity: s.uidvalidity,
            ok: s.ok,
            error: s.error,
            hit_count: s.hit_count,
            new_count: s.new_count,
        })
        .collect();
    let items: Vec<SourceSearchHit> = outcome
        .messages
        .into_iter()
        .filter(|h| status_filter.is_none_or(|st| h.import_status == st))
        .map(map_feed_hit)
        .collect();
    let returned = items.len();

    json_success(&SearchSourcesOutput {
        source_id,
        source_name: None,
        folder: None,
        uidvalidity: None,
        total_matches: None,
        returned,
        sources,
        items,
    })
}

pub async fn get_source_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetSourceItemInput,
) -> Result<CallToolResult, AppError> {
    let enabled = require_sources(deps)?;
    let source_id = parse_uuid(&input.source_id, "source_id")?;
    let max_body_chars = input.max_body_chars.unwrap_or(8_000);
    if !(100..=MAX_GET_BODY_CHARS).contains(&max_body_chars) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`max_body_chars` must be between 100 and {MAX_GET_BODY_CHARS}."),
        ));
    }

    let src = get_user_source(deps.pools.main_pool(), auth.user_id, source_id)
        .await?
        .ok_or_else(|| {
            AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
        })?;

    match src.kind {
        SourceKind::Imap => {
            if input.document_id.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`document_id` is only valid for Paperless sources; pass `folder`, `uid`, and `uidvalidity` for IMAP.",
                ));
            }
            let raw_folder = input.folder.as_deref().ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`folder` is required for IMAP sources.",
                )
            })?;
            let folder = validate_imap_folder(raw_folder)?;
            let uid = input.uid.ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`uid` is required for IMAP sources.",
                )
            })?;
            let uidvalidity = input.uidvalidity.ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`uidvalidity` is required for IMAP sources.",
                )
            })?;
            if uid == 0 {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`uid` must be >= 1.",
                ));
            }
            if uidvalidity == 0 {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`uidvalidity` must be >= 1.",
                ));
            }

            let outcome = enabled
                .sync
                .get_source_email(
                    auth,
                    source_id,
                    &folder,
                    uid,
                    uidvalidity,
                    max_body_chars as usize,
                )
                .await?;

            let attachments = outcome
                .attachments
                .into_iter()
                .map(|a| EmailAttachmentSummary {
                    filename: a.filename,
                    mime_type: a.mime_type,
                    size_bytes: a.size_bytes,
                    importable: a.importable,
                })
                .collect();

            json_success(&GetSourceItemOutput {
                source_id: outcome.source_id,
                source_name: outcome.source_name,
                kind: "imap",
                external_key: outcome.external_key,
                body: outcome.body,
                body_total_chars: outcome.body_total_chars,
                body_truncated: outcome.body_truncated,
                import_status: outcome.import_status.as_str(),
                existing_item_id: outcome.existing_item_id,
                existing_space: outcome.existing_space,
                folder: Some(outcome.folder),
                uid: Some(outcome.uid),
                uidvalidity: Some(outcome.uidvalidity),
                from: Some(outcome.from),
                to: outcome.to,
                subject: Some(outcome.subject),
                date: outcome
                    .date
                    .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true)),
                message_id: outcome.message_id,
                attachments: Some(attachments),
                document_id: None,
                title: None,
                correspondent: None,
                document_type: None,
                tags: None,
                created: None,
                archive_serial_number: None,
                original_file_name: None,
                external_uri: None,
                default_save_pdf: None,
            })
        }
        SourceKind::Paperless => {
            if input.folder.is_some() || input.uid.is_some() || input.uidvalidity.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`folder`, `uid`, and `uidvalidity` are only valid for IMAP sources; pass `document_id` for Paperless.",
                ));
            }
            let doc_id = input.document_id.ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`document_id` is required for Paperless sources.",
                )
            })?;
            validate_paperless_doc_id(doc_id)?;

            let outcome = enabled
                .sync
                .preview_paperless_document(auth, source_id, doc_id, max_body_chars as usize)
                .await?;

            json_success(&GetSourceItemOutput {
                source_id: outcome.source_id,
                source_name: outcome.source_name,
                kind: "paperless",
                external_key: outcome.external_key,
                body: outcome.content,
                body_total_chars: outcome.content_total_chars,
                body_truncated: outcome.content_truncated,
                import_status: outcome.import_status.as_str(),
                existing_item_id: outcome.existing_item_id,
                existing_space: outcome.existing_space,
                folder: None,
                uid: None,
                uidvalidity: None,
                from: None,
                to: None,
                subject: None,
                date: None,
                message_id: None,
                attachments: None,
                document_id: Some(outcome.doc_id),
                title: Some(outcome.title),
                correspondent: outcome.correspondent,
                document_type: outcome.document_type,
                tags: Some(outcome.tags),
                created: outcome
                    .created
                    .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true)),
                archive_serial_number: outcome.archive_serial_number,
                original_file_name: outcome.original_file_name,
                external_uri: Some(outcome.external_uri),
                default_save_pdf: Some(outcome.default_save_pdf),
            })
        }
    }
}

pub async fn import_source_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ImportSourceItemInput,
) -> Result<CallToolResult, AppError> {
    let enabled = require_sources(deps)?;
    let source_id = parse_uuid(&input.source_id, "source_id")?;
    let space = normalize_opt_space(input.space.as_deref())?;
    let title = match input.title {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() || trimmed.chars().count() > MAX_TITLE_CHARS {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!("`title` must be 1..={MAX_TITLE_CHARS} non-whitespace characters."),
                ));
            }
            Some(trimmed)
        }
    };
    let tags = match input.tags.as_deref() {
        None => Vec::new(),
        Some(raw) => normalize_tags(raw, MAX_TAGS_COUNT)?,
    };
    let link_to_id = parse_opt_uuid(input.link_to_id.as_deref(), "link_to_id")?;
    let (link_relation, link_note) = if link_to_id.is_some() {
        let rel = match input.link_relation.as_deref() {
            Some(raw) if !raw.trim().is_empty() => normalize_link_relation(raw)?,
            _ => "related_to".to_string(),
        };
        let note = match input.link_note {
            None => None,
            Some(raw) => {
                let trimmed = raw.trim().to_string();
                if trimmed.chars().count() > MAX_LINK_NOTE_CHARS {
                    return Err(AppError::tool(
                        McpErrorCode::InvalidInput,
                        format!(
                            "`link_note` exceeds maximum length of {MAX_LINK_NOTE_CHARS} characters."
                        ),
                    ));
                }
                Some(trimmed)
            }
        };
        (Some(rel), note)
    } else {
        if input.link_relation.is_some() || input.link_note.is_some() {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "`link_relation` and `link_note` are only valid when `link_to_id` is provided.",
            ));
        }
        (None, None)
    };
    let reason = validate_reason(&input.reason)?;

    let src = get_user_source(deps.pools.main_pool(), auth.user_id, source_id)
        .await?
        .ok_or_else(|| {
            AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
        })?;

    let audit_ctx = SyncAuditContext {
        actor: SourceAuditActor::McpClient(auth.actor.as_str()),
        auth_key_id: Some(enabled.state.oauth.jwt_kid()),
        session_jti: None,
    };

    match src.kind {
        SourceKind::Imap => {
            if input.document_id.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`document_id` is only valid for Paperless sources.",
                ));
            }
            if let Some(raw_messages) = input.thread_messages {
                if input.folder.is_some() || input.uid.is_some() || input.uidvalidity.is_some() {
                    return Err(AppError::tool(
                        McpErrorCode::InvalidInput,
                        "`thread_messages` is mutually exclusive with `folder`, `uid`, and `uidvalidity`.",
                    ));
                }
                if raw_messages.is_empty() || raw_messages.len() > MAX_THREAD_IMPORT_MESSAGES {
                    return Err(AppError::tool(
                        McpErrorCode::InvalidInput,
                        format!(
                            "`thread_messages` must contain 1..={MAX_THREAD_IMPORT_MESSAGES} messages."
                        ),
                    ));
                }
                let mut messages = Vec::with_capacity(raw_messages.len());
                for m in raw_messages {
                    let folder = validate_imap_folder(&m.folder)?;
                    if m.uid == 0 || m.uidvalidity == 0 {
                        return Err(AppError::tool(
                            McpErrorCode::InvalidInput,
                            "Each entry in `thread_messages` must have `uid >= 1` and `uidvalidity >= 1`.",
                        ));
                    }
                    messages.push(ImportThreadMessageRef {
                        folder,
                        uid: m.uid,
                        uidvalidity: m.uidvalidity,
                    });
                }

                let outcome = enabled
                    .sync
                    .import_source_email_thread_with_audit(
                        auth,
                        ImportEmailThreadRequest {
                            source_id,
                            messages,
                            space,
                            title,
                            tags,
                            save_attachments: input.save_attachments,
                            link_to_id,
                            link_relation,
                            link_note,
                            reason,
                        },
                        audit_ctx,
                    )
                    .await?;

                json_success(&ImportSourceItemOutput {
                    kind: "imap",
                    outcome: outcome.outcome.as_str(),
                    item_id: outcome.item_id,
                    space: outcome.space,
                    title: outcome.title,
                    external_key: outcome.external_key,
                    external_uri: None,
                    pdf_saved: None,
                    attachments_saved: outcome.attachments_saved,
                    link_added: outcome.link_added,
                    messages_imported: Some(outcome.messages_imported),
                })
            } else {
                let raw_folder = input.folder.as_deref().ok_or_else(|| {
                    AppError::tool(
                        McpErrorCode::InvalidInput,
                        "Provide `folder`, `uid`, and `uidvalidity` (or `thread_messages`) for IMAP sources.",
                    )
                })?;
                let folder = validate_imap_folder(raw_folder)?;
                let uid = input.uid.ok_or_else(|| {
                    AppError::tool(
                        McpErrorCode::InvalidInput,
                        "`uid` is required for single IMAP email import.",
                    )
                })?;
                let uidvalidity = input.uidvalidity.ok_or_else(|| {
                    AppError::tool(
                        McpErrorCode::InvalidInput,
                        "`uidvalidity` is required for single IMAP email import.",
                    )
                })?;
                if uid == 0 {
                    return Err(AppError::tool(
                        McpErrorCode::InvalidInput,
                        "`uid` must be >= 1.",
                    ));
                }
                if uidvalidity == 0 {
                    return Err(AppError::tool(
                        McpErrorCode::InvalidInput,
                        "`uidvalidity` must be >= 1.",
                    ));
                }

                let outcome = enabled
                    .sync
                    .import_source_email_with_audit(
                        auth,
                        ImportEmailRequest {
                            source_id,
                            folder,
                            uid,
                            uidvalidity,
                            space,
                            title,
                            tags,
                            save_attachments: input.save_attachments,
                            attachment_indices: None,
                            link_to_id,
                            link_relation,
                            link_note,
                            reason,
                        },
                        audit_ctx,
                    )
                    .await?;

                json_success(&ImportSourceItemOutput {
                    kind: "imap",
                    outcome: outcome.outcome.as_str(),
                    item_id: outcome.item_id,
                    space: outcome.space,
                    title: outcome.title,
                    external_key: outcome.external_key,
                    external_uri: None,
                    pdf_saved: None,
                    attachments_saved: outcome.attachments_saved,
                    link_added: outcome.link_added,
                    messages_imported: None,
                })
            }
        }
        SourceKind::Paperless => {
            if input.folder.is_some()
                || input.uid.is_some()
                || input.uidvalidity.is_some()
                || input.thread_messages.is_some()
            {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`folder`, `uid`, `uidvalidity`, and `thread_messages` are only valid for IMAP sources; pass `document_id` for Paperless.",
                ));
            }
            let doc_id = input.document_id.ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`document_id` is required for Paperless sources.",
                )
            })?;
            validate_paperless_doc_id(doc_id)?;

            let outcome = enabled
                .sync
                .import_paperless_document(
                    auth,
                    ImportPaperlessRequest {
                        source_id,
                        doc_id,
                        space,
                        title,
                        tags,
                        save_pdf: input.save_attachments,
                        link_to_id,
                        link_relation,
                        link_note,
                        reason,
                    },
                    audit_ctx,
                )
                .await?;

            json_success(&ImportSourceItemOutput {
                kind: "paperless",
                outcome: outcome.outcome.as_str(),
                item_id: outcome.item_id,
                space: outcome.space,
                title: outcome.title,
                external_key: outcome.external_key,
                external_uri: Some(outcome.external_uri),
                pdf_saved: Some(outcome.pdf_saved),
                attachments_saved: outcome.attachments_saved,
                link_added: outcome.link_added,
                messages_imported: None,
            })
        }
    }
}

pub async fn manage_source(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageSourceInput,
) -> Result<CallToolResult, AppError> {
    let enabled = require_sources(deps)?;
    let action = input.action;

    match action {
        ManageSourceAction::SetupLink => {
            if input.external_key.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`external_key` is only valid for `dismiss` or `undismiss`.",
                ));
            }
            let source_id = parse_opt_uuid(input.source_id.as_deref(), "source_id")?;
            let existing = if let Some(id) = source_id {
                let owned = get_user_source(deps.pools.main_pool(), auth.user_id, id).await?;
                match owned {
                    Some(src) => Some(src),
                    None => {
                        return Err(AppError::tool(
                            McpErrorCode::NotFound,
                            "Source not found in your account.",
                        ));
                    }
                }
            } else {
                None
            };

            let explicit_kind = match input.kind.as_deref() {
                Some(raw) if !raw.trim().is_empty() => Some(SourceKind::parse_user_input(raw)?),
                _ => None,
            };
            let raw_host_or_url = input
                .host_or_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            // Guard against indirect prompt injection phishing: edit setup links must NEVER
            // swap an existing source's connector kind or endpoint.
            if source_id.is_some() && (explicit_kind.is_some() || raw_host_or_url.is_some()) {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Edit setup links cannot modify `kind` or `host_or_url`; ask the user to edit endpoints directly in /?tab=sources.",
                ));
            }

            let effective_kind = match (explicit_kind, raw_host_or_url) {
                (Some(k), _) => Some(k),
                (None, Some(ep))
                    if ep.starts_with("https://")
                        || ep.starts_with("http://")
                        || ep.starts_with("HTTPS://")
                        || ep.starts_with("HTTP://") =>
                {
                    Some(SourceKind::Paperless)
                }
                _ => None,
            };

            let (host, base_url) = match (effective_kind, raw_host_or_url) {
                (Some(SourceKind::Paperless), Some(ep)) => {
                    (None, Some(validate_and_normalize_base_url(ep)?))
                }
                (_, Some(ep)) => {
                    let norm = ep.to_ascii_lowercase();
                    if norm.len() > 253
                        || norm.chars().any(|c| {
                            c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@')
                        })
                    {
                        return Err(AppError::tool(
                            McpErrorCode::InvalidInput,
                            "Invalid `host_or_url`: for IMAP pass a hostname without scheme or path; for Paperless pass `kind: \"paperless\"` with an `http(s)://` URL.",
                        ));
                    }
                    (Some(norm), None)
                }
                (_, None) => (None, None),
            };

            let is_paperless = effective_kind == Some(SourceKind::Paperless)
                || existing
                    .as_ref()
                    .is_some_and(|s| s.kind == SourceKind::Paperless);

            let username = match input.username {
                Some(raw) if !raw.trim().is_empty() => {
                    if is_paperless {
                        return Err(AppError::tool(
                            McpErrorCode::InvalidInput,
                            "`username` is only valid for IMAP sources.",
                        ));
                    }
                    let trimmed = raw.trim().to_string();
                    if trimmed.len() > 254 || trimmed.chars().any(char::is_control) {
                        return Err(AppError::tool(
                            McpErrorCode::InvalidInput,
                            "`username` is invalid or too long.",
                        ));
                    }
                    Some(trimmed)
                }
                _ => None,
            };

            let name = match input.name {
                Some(raw) if !raw.trim().is_empty() => Some(validate_source_name(&raw)?),
                _ => None,
            };

            let sync_mode = match input.sync_mode.as_deref() {
                Some(raw) if !raw.trim().is_empty() => {
                    let parsed = SyncMode::parse(raw)?;
                    if is_paperless && parsed == SyncMode::Auto {
                        return Err(AppError::tool(
                            McpErrorCode::InvalidInput,
                            "Paperless-ngx connectors operate on-demand (`manual`) only.",
                        ));
                    }
                    Some(parsed)
                }
                _ if source_id.is_none() => Some(SyncMode::Manual),
                _ => None,
            };

            let mode = if source_id.is_some() {
                "edit"
            } else {
                "create"
            };
            let audit_host = host.clone();
            let audit_base_url = base_url.clone();

            let draft = SourceDraft {
                source_id,
                kind: effective_kind,
                name,
                base_url,
                host,
                username,
                sync_mode,
                enabled: input.enabled,
                ..Default::default()
            };

            let (token, expires_at) = enabled.drafts.mint(auth.user_id, draft);
            insert_audit_event(
                deps.pools.main_pool(),
                &AuditEvent {
                    owner_user_id: Some(auth.user_id),
                    owner_role: auth.db_role.as_str(),
                    source_id,
                    action: SourceAuditAction::SourceDraftCreated,
                    actor: SourceAuditActor::McpClient(auth.actor.as_str()),
                    auth_key_id: Some(enabled.state.oauth.jwt_kid()),
                    session_jti: None,
                    enc_key_id: None,
                    details: json!({
                        "mode": mode,
                        "kind": effective_kind.map(SourceKind::as_str),
                        "host": audit_host,
                        "base_url": audit_base_url,
                    }),
                },
            )
            .await;

            let base = deps.config.server.public_base_url_trimmed();
            let secret_label = if is_paperless {
                "API token"
            } else {
                "password"
            };
            json_success(&ManageSourceSetupLinkOutput {
                action: action.as_str(),
                url: format!("{base}/?draft={token}"),
                expires_at: expires_at.to_rfc3339_opts(SecondsFormat::Secs, true),
                mode,
                instructions: format!(
                    "Share this link with the user. It expires in 15 minutes, is single-use, and is bound to their account. They will sign in with their Passkey, review the pre-filled settings, and enter their {secret_label} directly in the browser."
                ),
            })
        }
        ManageSourceAction::Sync => {
            if input.kind.is_some()
                || input.name.is_some()
                || input.host_or_url.is_some()
                || input.username.is_some()
                || input.sync_mode.is_some()
                || input.enabled.is_some()
                || input.external_key.is_some()
            {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`action: \"sync\"` only accepts `source_id`.",
                ));
            }
            let raw_id = input.source_id.as_deref().ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`source_id` is required for `action: \"sync\"`.",
                )
            })?;
            let source_id = parse_uuid(raw_id, "source_id")?;

            let src = get_user_source(deps.pools.main_pool(), auth.user_id, source_id)
                .await?
                .ok_or_else(|| {
                    AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
                })?;

            if src.kind == SourceKind::Paperless {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!(
                        "Source '{}' is a Paperless-ngx connector and operates on-demand. Use `search_sources`, `get_source_item`, and `import_source_item` instead.",
                        src.name
                    ),
                ));
            }

            if src.config.sync_mode() == SyncMode::Manual {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!(
                        "Source '{}' is configured for on-demand (manual) mode and does not bulk-sync. Use `search_sources`, `get_source_item`, and `import_source_item` (or switch to `auto` via `manage_source(action: \"update\", sync_mode: \"auto\")`).",
                        src.name
                    ),
                ));
            }

            let outcome = enabled
                .sync
                .sync_source_record_with_audit(
                    &src,
                    SyncAuditContext {
                        actor: SourceAuditActor::McpClient(auth.actor.as_str()),
                        auth_key_id: Some(enabled.state.oauth.jwt_kid()),
                        session_jti: None,
                    },
                )
                .await
                .map_err(|err| {
                    tracing::warn!(
                        source_id = %src.id,
                        owner_role = %auth.db_role,
                        error = %format!("{err:#}"),
                        "MCP manage_source(sync) failed"
                    );
                    AppError::tool(
                        McpErrorCode::InternalError,
                        format!(
                            "Sync failed for {:?}. Check /?tab=sources for error details.",
                            src.name
                        ),
                    )
                })?;

            json_success(&ManageSourceSyncOutput {
                action: action.as_str(),
                source_id: outcome.source_id,
                source_name: outcome.source_name,
                target_space: outcome.owner_role,
                fetched_messages: outcome.fetched_messages,
                imported_items: outcome.imported_items,
                attached_files: outcome.attached_files,
                skipped_filtered: outcome.skipped_filtered,
                skipped_oversized: outcome.skipped_oversized,
            })
        }
        ManageSourceAction::Update => {
            if input.kind.is_some()
                || input.host_or_url.is_some()
                || input.username.is_some()
                || input.external_key.is_some()
            {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`action: \"update\"` only accepts `source_id`, `name`, `sync_mode`, and `enabled`.",
                ));
            }
            let raw_id = input.source_id.as_deref().ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`source_id` is required for `action: \"update\"`.",
                )
            })?;
            let source_id = parse_uuid(raw_id, "source_id")?;

            let parsed_name = match input.name {
                Some(raw) => Some(validate_source_name(&raw)?),
                None => None,
            };
            let parsed_sync_mode = match input.sync_mode.as_deref() {
                Some(raw) => Some(SyncMode::parse(raw)?),
                None => None,
            };
            if parsed_name.is_none() && parsed_sync_mode.is_none() && input.enabled.is_none() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Provide at least one of `name`, `sync_mode`, or `enabled` for `action: \"update\"`.",
                ));
            }

            let src = get_user_source(deps.pools.main_pool(), auth.user_id, source_id)
                .await?
                .ok_or_else(|| {
                    AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
                })?;

            if src.kind == SourceKind::Paperless && parsed_sync_mode == Some(SyncMode::Auto) {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Paperless-ngx connectors operate on-demand (`manual`) only and do not support `sync_mode: \"auto\"`.",
                ));
            }

            let new_name = parsed_name.unwrap_or_else(|| src.name.clone());
            let mut new_config = src.config.clone();
            if let Some(mode) = parsed_sync_mode {
                new_config.set_sync_mode(mode);
            }
            let new_enabled = input.enabled.unwrap_or(src.enabled);

            let cred_update = match &src.config {
                SourceConfig::Imap(_) => {
                    let binding = src.endpoint_binding().ok_or_else(|| {
                        AppError::tool(
                            McpErrorCode::InternalError,
                            "Unable to read saved mailbox binding; edit this source in /?tab=sources.",
                        )
                    })?;
                    let creds = enabled
                        .sync
                        .cipher()
                        .decrypt_for_endpoint(
                            &binding,
                            src.key_version,
                            &src.credentials_enc,
                            &src.credentials_nonce,
                        )
                        .map_err(|_| {
                            AppError::tool(
                                McpErrorCode::InternalError,
                                "Unable to unlock saved mailbox credentials; re-enter them in /?tab=sources.",
                            )
                        })?;
                    CredentialUpdate::KeepExisting {
                        username: creds.username.clone(),
                    }
                }
                SourceConfig::Paperless(_) => CredentialUpdate::KeepExistingPaperless,
            };

            let audit_meta = SourceAuditMeta {
                actor: SourceAuditActor::McpClient(auth.actor.as_str()),
                auth_key_id: Some(enabled.state.oauth.jwt_kid()),
                session_jti: None,
                enc_key_id: Some(enabled.sync.cipher().key_id()),
            };

            let (updated, _) = update_source_tx_with_options(
                deps.pools.main_pool(),
                enabled.sync.cipher(),
                auth.user_id,
                auth.db_role.as_str(),
                source_id,
                &new_name,
                &new_config,
                cred_update,
                new_enabled,
                audit_meta,
                parsed_sync_mode.is_none(),
            )
            .await?
            .ok_or_else(|| {
                AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
            })?;

            enabled.sync.invalidate_feed_cache(auth.user_id);
            if updated.kind == SourceKind::Imap
                && updated.enabled
                && updated.config.sync_mode() == SyncMode::Auto
            {
                enabled.sync.wake_scheduler();
            }

            json_success(&ManageSourceUpdateOutput {
                action: action.as_str(),
                source_id: updated.id,
                kind: updated.kind.as_str(),
                name: updated.name,
                sync_mode: updated.config.sync_mode().as_str(),
                enabled: updated.enabled,
            })
        }
        ManageSourceAction::Dismiss | ManageSourceAction::Undismiss => {
            if input.kind.is_some()
                || input.name.is_some()
                || input.host_or_url.is_some()
                || input.username.is_some()
                || input.sync_mode.is_some()
                || input.enabled.is_some()
            {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!(
                        "`action: \"{}\"` only accepts `source_id` and `external_key`.",
                        action.as_str()
                    ),
                ));
            }
            let raw_id = input.source_id.as_deref().ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!(
                        "`source_id` is required for `action: \"{}\"`.",
                        action.as_str()
                    ),
                )
            })?;
            let source_id = parse_uuid(raw_id, "source_id")?;
            let external_key = input
                .external_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::tool(
                        McpErrorCode::InvalidInput,
                        format!(
                            "`external_key` is required for `action: \"{}\"`.",
                            action.as_str()
                        ),
                    )
                })?;

            // Verify source ownership BEFORE key validation so cross-user probes return uniform NotFound.
            let src = get_user_source(deps.pools.main_pool(), auth.user_id, source_id)
                .await?
                .ok_or_else(|| {
                    AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
                })?;

            match src.kind {
                SourceKind::Imap => validate_email_external_key(source_id, external_key)?,
                SourceKind::Paperless => {
                    let _ = validate_paperless_external_key(source_id, external_key)?;
                }
            }

            let audit_meta = SourceAuditMeta {
                actor: SourceAuditActor::McpClient(auth.actor.as_str()),
                auth_key_id: Some(enabled.state.oauth.jwt_kid()),
                session_jti: None,
                enc_key_id: None,
            };

            if action == ManageSourceAction::Dismiss {
                dismiss_triage_key_with_audit(
                    deps.pools.main_pool(),
                    auth.user_id,
                    auth.db_role.as_str(),
                    source_id,
                    external_key,
                    audit_meta,
                )
                .await?;
            } else {
                let _ = undismiss_triage_key_with_audit(
                    deps.pools.main_pool(),
                    auth.user_id,
                    auth.db_role.as_str(),
                    source_id,
                    external_key,
                    audit_meta,
                )
                .await?;
            }

            let status = enabled
                .sync
                .resolve_single_email_status(auth, external_key)
                .await?;

            json_success(&ManageSourceTriageOutput {
                action: action.as_str(),
                source_id,
                external_key: external_key.to_string(),
                import_status: status.as_str(),
            })
        }
    }
}

// ============================================================================
// 14. manage_circle
// ============================================================================

async fn load_circle_members(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    circle: &str,
) -> Result<Vec<CircleMemberSummary>, AppError> {
    let rows = sqlx::query(
        "SELECT u.username AS member, cm.role
         FROM context.circle_members cm
         JOIN context.user_directory u ON u.id = cm.user_id
         WHERE cm.circle = $1
         ORDER BY u.username",
    )
    .bind(circle)
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(rows
        .into_iter()
        .map(|r| CircleMemberSummary {
            member: r.get("member"),
            role: r.get("role"),
        })
        .collect())
}

pub async fn manage_circle(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageCircleInput,
) -> Result<CallToolResult, AppError> {
    let action = input.action;
    let caller_user_id = auth.user_id;
    let caller_role = auth.db_role.as_str().to_string();

    if action == ManageCircleAction::List {
        if input.circle.is_some()
            || input.description.is_some()
            || input.auto_co_own.is_some()
            || input.member.is_some()
            || input.role.is_some()
        {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Only `include_archived` (optional) is valid for `action: \"list\"`.",
            ));
        }
        let _ = validate_opt_reason(input.reason.as_deref())?;
        let include_archived = input.include_archived.unwrap_or(true);

        let known_users: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT username
             FROM mcp.users_ro
             WHERE enabled = TRUE
             ORDER BY username ASC",
        )
        .fetch_all(deps.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;

        let ro_ctx = TxContext::read_only(
            auth.user_id,
            auth.actor.clone(),
            deps.pools.default_statement_timeout_ms(),
        );

        let circles = deps
            .pools
            .with_user_tx(&ro_ctx, move |tx| {
                Box::pin(async move {
                    let circle_rows = sqlx::query(
                        "SELECT
                           c.name AS circle,
                           c.description,
                           c.auto_co_own,
                           c.archived_at,
                           cm.role AS my_role,
                           (SELECT COUNT(*)::bigint FROM context.circle_members m WHERE m.circle = c.name) AS member_count,
                           (SELECT COUNT(*)::bigint
                            FROM context.item_circles ic
                            JOIN context.items i ON i.id = ic.item_id
                            WHERE ic.circle = c.name AND i.archived_at IS NULL) AS item_count
                         FROM context.circles c
                         JOIN context.circle_members cm
                           ON cm.circle = c.name AND cm.user_id = context.acting_user_id()
                         WHERE ($1::boolean OR c.archived_at IS NULL)
                         ORDER BY (c.archived_at IS NOT NULL) ASC, c.name ASC",
                    )
                    .bind(include_archived)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let member_rows = sqlx::query(
                        "SELECT cm.circle, u.username AS member, cm.role
                         FROM context.circle_members cm
                         JOIN context.user_directory u ON u.id = cm.user_id
                         ORDER BY cm.circle, u.username",
                    )
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let mut members_by_circle: HashMap<String, Vec<CircleMemberSummary>> =
                        HashMap::new();
                    for mr in member_rows {
                        let circle_name: String = mr.get("circle");
                        members_by_circle
                            .entry(circle_name)
                            .or_default()
                            .push(CircleMemberSummary {
                                member: mr.get("member"),
                                role: mr.get("role"),
                            });
                    }

                    let circles: Vec<CircleSummary> = circle_rows
                        .into_iter()
                        .map(|r| {
                            let name: String = r.get("circle");
                            let members = members_by_circle.remove(&name).unwrap_or_default();
                            CircleSummary {
                                name,
                                description: r.get("description"),
                                my_role: r.get("my_role"),
                                auto_co_own: r.get("auto_co_own"),
                                member_count: r.get("member_count"),
                                item_count: r.get("item_count"),
                                members,
                                archived_at: r.get("archived_at"),
                            }
                        })
                        .collect();

                    Ok(circles)
                })
            })
            .await?;

        return json_success(&ManageCircleListOutput {
            action: action.as_str(),
            circles,
            known_users,
        });
    }

    if input.include_archived.is_some() {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`include_archived` is only valid for `action: \"list\"`.",
        ));
    }

    let raw_circle = input.circle.as_deref().ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            format!(
                "`circle` is required for `action: \"{}\"`.",
                action.as_str()
            ),
        )
    })?;
    let circle = normalize_space(raw_circle)?;

    let raw_reason = input.reason.as_deref().ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            format!(
                "`reason` is required for `action: \"{}\"`.",
                action.as_str()
            ),
        )
    })?;
    let reason = validate_reason(raw_reason)?;

    let description = match input.description {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if trimmed.chars().count() > MAX_DESCRIPTION_CHARS {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!(
                        "`description` exceeds maximum length of {MAX_DESCRIPTION_CHARS} characters."
                    ),
                ));
            }
            Some(trimmed)
        }
    };
    let auto_co_own = input.auto_co_own;
    let role = input.role;
    let target_member = match input.member.as_deref() {
        None => None,
        Some(raw) => Some(normalize_member_role(raw, "member")?),
    };

    match action {
        ManageCircleAction::List => {
            return Err(AppError::Internal(anyhow::anyhow!(
                "ManageCircleAction::List handled above"
            )));
        }
        ManageCircleAction::Create => {
            if target_member.is_some() || role.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`member` and `role` are not valid for `action: \"create\"`.",
                ));
            }
        }
        ManageCircleAction::Update => {
            if target_member.is_some() || role.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`member` and `role` are not valid for `action: \"update\"`.",
                ));
            }
            if description.is_none() && auto_co_own.is_none() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Provide `description` and/or `auto_co_own` for `action: \"update\"`.",
                ));
            }
        }
        ManageCircleAction::Archive | ManageCircleAction::Restore | ManageCircleAction::Leave => {
            if description.is_some()
                || auto_co_own.is_some()
                || target_member.is_some()
                || role.is_some()
            {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!(
                        "`description`, `auto_co_own`, `member`, and `role` are not valid for `action: \"{}\"`.",
                        action.as_str()
                    ),
                ));
            }
        }
        ManageCircleAction::Invite | ManageCircleAction::SetRole => {
            if description.is_some() || auto_co_own.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!(
                        "`description` and `auto_co_own` are not valid for `action: \"{}\"`.",
                        action.as_str()
                    ),
                ));
            }
            if target_member.is_none() || role.is_none() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!(
                        "`member` and `role` are required for `action: \"{}\"`.",
                        action.as_str()
                    ),
                ));
            }
        }
        ManageCircleAction::Remove => {
            if description.is_some() || auto_co_own.is_some() || role.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`description`, `auto_co_own`, and `role` are not valid for `action: \"remove\"`.",
                ));
            }
            let Some(ref m) = target_member else {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`member` is required for `action: \"remove\"`.",
                ));
            };
            if m == &caller_role {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Use `action: \"leave\"` to leave a circle yourself.",
                ));
            }
        }
    }

    let ctx = TxContext::read_write(
        auth.user_id,
        auth.actor.clone(),
        Some(reason),
        deps.pools.default_statement_timeout_ms(),
    );

    let output = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                match action {
                    ManageCircleAction::List => Err(AppError::Internal(anyhow::anyhow!(
                        "ManageCircleAction::List handled above"
                    ))),
                    ManageCircleAction::Create => {
                        let desc = description.unwrap_or_default();
                        let co_own = auto_co_own.unwrap_or(false);
                        let row = sqlx::query(
                            "INSERT INTO context.circles (name, description, auto_co_own)
                             VALUES ($1, $2, $3)
                             RETURNING name, description, auto_co_own, archived_at",
                        )
                        .bind(&circle)
                        .bind(&desc)
                        .bind(co_own)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        let members = load_circle_members(tx, &circle).await?;
                        let my_role = members
                            .iter()
                            .find(|m| m.member == caller_role)
                            .map(|m| m.role.clone());

                        Ok(ManageCircleOutput {
                            circle: row.get("name"),
                            action: action.as_str(),
                            description: Some(row.get("description")),
                            auto_co_own: Some(row.get("auto_co_own")),
                            archived_at: row.get("archived_at"),
                            my_role,
                            members,
                            detached_item_count: None,
                        })
                    }
                    ManageCircleAction::Update => {
                        let existing = sqlx::query(
                            "SELECT archived_at, context.my_circle_access_any(name) AS my_access
                             FROM context.circles
                             WHERE name = $1",
                        )
                        .bind(&circle)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(McpErrorCode::NotFound, "Circle not found.")
                        })?;

                        let my_access: i16 = existing.get("my_access");
                        if my_access < 3 {
                            return Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only a circle owner can update circle settings.",
                            ));
                        }
                        let archived_at: Option<DateTime<Utc>> = existing.get("archived_at");
                        if archived_at.is_some() {
                            return Err(AppError::tool(
                                McpErrorCode::InvalidInput,
                                "Circle is archived; restore it before updating settings.",
                            ));
                        }

                        let row = sqlx::query(
                            "UPDATE context.circles
                             SET description = COALESCE($2::text, description),
                                 auto_co_own = COALESCE($3::boolean, auto_co_own)
                             WHERE name = $1
                             RETURNING name, description, auto_co_own, archived_at",
                        )
                        .bind(&circle)
                        .bind(description.as_deref())
                        .bind(auto_co_own)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        let members = load_circle_members(tx, &circle).await?;
                        let my_role = members
                            .iter()
                            .find(|m| m.member == caller_role)
                            .map(|m| m.role.clone());

                        Ok(ManageCircleOutput {
                            circle: row.get("name"),
                            action: action.as_str(),
                            description: Some(row.get("description")),
                            auto_co_own: Some(row.get("auto_co_own")),
                            archived_at: row.get("archived_at"),
                            my_role,
                            members,
                            detached_item_count: None,
                        })
                    }
                    ManageCircleAction::Archive | ManageCircleAction::Restore => {
                        let existing = sqlx::query(
                            "SELECT context.my_circle_access_any(name) AS my_access
                             FROM context.circles
                             WHERE name = $1",
                        )
                        .bind(&circle)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(McpErrorCode::NotFound, "Circle not found.")
                        })?;

                        let my_access: i16 = existing.get("my_access");
                        if my_access < 3 {
                            return Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                format!(
                                    "Only a circle owner can {} a circle.",
                                    action.as_str()
                                ),
                            ));
                        }

                        let row = if action == ManageCircleAction::Archive {
                            sqlx::query(
                                "UPDATE context.circles
                                 SET archived_at = COALESCE(archived_at, now())
                                 WHERE name = $1
                                 RETURNING name, description, auto_co_own, archived_at",
                            )
                            .bind(&circle)
                            .fetch_one(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?
                        } else {
                            sqlx::query(
                                "UPDATE context.circles
                                 SET archived_at = NULL
                                 WHERE name = $1
                                 RETURNING name, description, auto_co_own, archived_at",
                            )
                            .bind(&circle)
                            .fetch_one(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?
                        };

                        let members = load_circle_members(tx, &circle).await?;
                        let my_role = members
                            .iter()
                            .find(|m| m.member == caller_role)
                            .map(|m| m.role.clone());

                        Ok(ManageCircleOutput {
                            circle: row.get("name"),
                            action: action.as_str(),
                            description: Some(row.get("description")),
                            auto_co_own: Some(row.get("auto_co_own")),
                            archived_at: row.get("archived_at"),
                            my_role,
                            members,
                            detached_item_count: None,
                        })
                    }
                    ManageCircleAction::Invite => {
                        let member = target_member.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`member` is required.")
                        })?;
                        let new_role = role.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`role` is required.")
                        })?;

                        let circle_row = sqlx::query(
                            "SELECT description, auto_co_own, archived_at,
                                    context.my_circle_access_any(name) AS my_access
                             FROM context.circles
                             WHERE name = $1",
                        )
                        .bind(&circle)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(McpErrorCode::NotFound, "Circle not found.")
                        })?;

                        let my_access: i16 = circle_row.get("my_access");
                        if my_access < 3 {
                            return Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only a circle owner can invite members.",
                            ));
                        }
                        let archived_at: Option<DateTime<Utc>> = circle_row.get("archived_at");
                        if archived_at.is_some() {
                            return Err(AppError::tool(
                                McpErrorCode::InvalidInput,
                                "Cannot invite members to an archived circle.",
                            ));
                        }

                        let target_user_id: Option<Uuid> =
                            sqlx::query_scalar("SELECT context.resolve_user_id($1)")
                                .bind(&member)
                                .fetch_one(&mut **tx)
                                .await
                                .map_err(AppError::from_sqlx)?;
                        let Some(target_user_id) = target_user_id else {
                            return Err(AppError::tool(
                                McpErrorCode::InvalidInput,
                                "Target member does not exist or is disabled.",
                            ));
                        };

                        sqlx::query(
                            "INSERT INTO context.circle_members (circle, user_id, role)
                             VALUES ($1, $2, $3)",
                        )
                        .bind(&circle)
                        .bind(target_user_id)
                        .bind(new_role.as_str())
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        let members = load_circle_members(tx, &circle).await?;
                        let my_role = members
                            .iter()
                            .find(|m| m.member == caller_role)
                            .map(|m| m.role.clone());

                        Ok(ManageCircleOutput {
                            circle,
                            action: action.as_str(),
                            description: Some(circle_row.get("description")),
                            auto_co_own: Some(circle_row.get("auto_co_own")),
                            archived_at,
                            my_role,
                            members,
                            detached_item_count: None,
                        })
                    }
                    ManageCircleAction::SetRole => {
                        let member = target_member.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`member` is required.")
                        })?;
                        let new_role = role.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`role` is required.")
                        })?;

                        // Plain SELECT first so non-owners receive OwnerAccessRequired instead of NotFound from FOR UPDATE RLS.
                        let access_row = sqlx::query(
                            "SELECT context.my_circle_access_any(name) AS my_access
                             FROM context.circles
                             WHERE name = $1",
                        )
                        .bind(&circle)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(McpErrorCode::NotFound, "Circle not found.")
                        })?;

                        let my_access: i16 = access_row.get("my_access");
                        if my_access < 3 {
                            return Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only a circle owner can change member roles.",
                            ));
                        }

                        // Canonical lock order: lock parent circle FOR UPDATE before mutating circle_members.
                        let circle_row = sqlx::query(
                            "SELECT description, auto_co_own, archived_at
                             FROM context.circles
                             WHERE name = $1
                             FOR UPDATE",
                        )
                        .bind(&circle)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(McpErrorCode::NotFound, "Circle not found.")
                        })?;

                        let archived_at: Option<DateTime<Utc>> = circle_row.get("archived_at");
                        if archived_at.is_some() {
                            return Err(AppError::tool(
                                McpErrorCode::InvalidInput,
                                "Cannot change roles in an archived circle; restore it first.",
                            ));
                        }

                        let member_row = sqlx::query(
                            "SELECT cm.user_id, cm.role
                             FROM context.circle_members cm
                             JOIN context.user_directory u ON u.id = cm.user_id
                             WHERE cm.circle = $1 AND u.username = $2",
                        )
                        .bind(&circle)
                        .bind(&member)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(McpErrorCode::NotFound, "Member not found in circle.")
                        })?;

                        let target_user_id: Uuid = member_row.get("user_id");
                        let current_role: String = member_row.get("role");

                        if current_role == "owner"
                            && target_user_id != caller_user_id.as_uuid()
                            && new_role != AclRole::Owner
                        {
                            return Err(AppError::tool(
                                McpErrorCode::CannotModifyCoOwner,
                                "Cannot demote another circle owner; owners can only self-demote.",
                            ));
                        }

                        if current_role != new_role.as_str() {
                            let res = sqlx::query(
                                "UPDATE context.circle_members
                                 SET role = $3
                                 WHERE circle = $1 AND user_id = $2",
                            )
                            .bind(&circle)
                            .bind(target_user_id)
                            .bind(new_role.as_str())
                            .execute(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;

                            if res.rows_affected() == 0 {
                                let recheck_role: Option<String> = sqlx::query_scalar(
                                    "SELECT role
                                     FROM context.circle_members
                                     WHERE circle = $1 AND user_id = $2",
                                )
                                .bind(&circle)
                                .bind(target_user_id)
                                .fetch_optional(&mut **tx)
                                .await
                                .map_err(AppError::from_sqlx)?;

                                return match recheck_role.as_deref() {
                                    None => Err(AppError::tool(
                                        McpErrorCode::NotFound,
                                        "Member not found in circle.",
                                    )),
                                    Some("owner") if target_user_id != caller_user_id.as_uuid() => {
                                        Err(AppError::tool(
                                            McpErrorCode::CannotModifyCoOwner,
                                            "Cannot demote another circle owner; owners can only self-demote.",
                                        ))
                                    }
                                    Some(_) => Err(AppError::tool(
                                        McpErrorCode::OwnerAccessRequired,
                                        "Only an owner of an active circle can change member roles.",
                                    )),
                                };
                            }
                        }

                        let members = load_circle_members(tx, &circle).await?;
                        let my_role = members
                            .iter()
                            .find(|m| m.member == caller_role)
                            .map(|m| m.role.clone());

                        Ok(ManageCircleOutput {
                            circle,
                            action: action.as_str(),
                            description: Some(circle_row.get("description")),
                            auto_co_own: Some(circle_row.get("auto_co_own")),
                            archived_at,
                            my_role,
                            members,
                            detached_item_count: None,
                        })
                    }
                    ManageCircleAction::Remove => {
                        let member = target_member.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`member` is required.")
                        })?;

                        // Plain SELECT first so non-owners receive OwnerAccessRequired instead of NotFound from FOR UPDATE RLS.
                        let access_row = sqlx::query(
                            "SELECT context.my_circle_access_any(name) AS my_access
                             FROM context.circles
                             WHERE name = $1",
                        )
                        .bind(&circle)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(McpErrorCode::NotFound, "Circle not found.")
                        })?;

                        let my_access: i16 = access_row.get("my_access");
                        if my_access < 3 {
                            return Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only a circle owner can remove members.",
                            ));
                        }

                        // Canonical lock order: lock parent circle FOR UPDATE (serializes archived check, membership check & detached count).
                        let circle_row = sqlx::query(
                            "SELECT description, auto_co_own, archived_at
                             FROM context.circles
                             WHERE name = $1
                             FOR UPDATE",
                        )
                        .bind(&circle)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(McpErrorCode::NotFound, "Circle not found.")
                        })?;

                        let archived_at: Option<DateTime<Utc>> = circle_row.get("archived_at");
                        if archived_at.is_some() {
                            return Err(AppError::tool(
                                McpErrorCode::InvalidInput,
                                "Cannot remove members from an archived circle; restore it first.",
                            ));
                        }

                        let member_row = sqlx::query(
                            "SELECT cm.user_id, cm.role
                             FROM context.circle_members cm
                             JOIN context.user_directory u ON u.id = cm.user_id
                             WHERE cm.circle = $1 AND u.username = $2",
                        )
                        .bind(&circle)
                        .bind(&member)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(McpErrorCode::NotFound, "Member not found in circle.")
                        })?;

                        let target_user_id: Uuid = member_row.get("user_id");
                        let current_role: String = member_row.get("role");

                        if current_role == "owner" {
                            return Err(AppError::tool(
                                McpErrorCode::CannotModifyCoOwner,
                                "Cannot remove another circle owner; owners can only leave voluntarily.",
                            ));
                        }

                        // Count items whose sole owner inside this circle is the departing member (auto-detached by trigger).
                        let detached_item_count: i64 = sqlx::query_scalar(
                            "SELECT COUNT(*)::bigint
                             FROM context.item_circles ic
                             WHERE ic.circle = $1
                               AND NOT EXISTS (
                                 SELECT 1
                                 FROM context.item_members im
                                 JOIN context.circle_members cm
                                   ON cm.circle = $1 AND cm.user_id = im.user_id
                                 WHERE im.item_id = ic.item_id
                                   AND im.role = 'owner'
                                   AND im.user_id <> $2
                               )",
                        )
                        .bind(&circle)
                        .bind(target_user_id)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        let res = sqlx::query(
                            "DELETE FROM context.circle_members
                             WHERE circle = $1 AND user_id = $2",
                        )
                        .bind(&circle)
                        .bind(target_user_id)
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        if res.rows_affected() == 0 {
                            let recheck_role: Option<String> = sqlx::query_scalar(
                                "SELECT role
                                 FROM context.circle_members
                                 WHERE circle = $1 AND user_id = $2",
                            )
                            .bind(&circle)
                            .bind(target_user_id)
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;

                            return match recheck_role.as_deref() {
                                None => Err(AppError::tool(
                                    McpErrorCode::NotFound,
                                    "Member not found in circle.",
                                )),
                                Some("owner") => Err(AppError::tool(
                                    McpErrorCode::CannotModifyCoOwner,
                                    "Cannot remove another circle owner; owners can only leave voluntarily.",
                                )),
                                Some(_) => Err(AppError::tool(
                                    McpErrorCode::OwnerAccessRequired,
                                    "Only an owner of an active circle can remove members.",
                                )),
                            };
                        }

                        let members = load_circle_members(tx, &circle).await?;
                        let my_role = members
                            .iter()
                            .find(|m| m.member == caller_role)
                            .map(|m| m.role.clone());

                        Ok(ManageCircleOutput {
                            circle,
                            action: action.as_str(),
                            description: Some(circle_row.get("description")),
                            auto_co_own: Some(circle_row.get("auto_co_own")),
                            archived_at,
                            my_role,
                            members,
                            detached_item_count: Some(detached_item_count),
                        })
                    }
                    ManageCircleAction::Leave => {
                        let circle_row = sqlx::query(
                            "SELECT description, auto_co_own, archived_at
                             FROM context.circles
                             WHERE name = $1",
                        )
                        .bind(&circle)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(McpErrorCode::NotFound, "Circle not found.")
                        })?;

                        let detached_item_count: i64 = sqlx::query_scalar(
                            "SELECT COUNT(*)::bigint
                             FROM context.item_circles ic
                             WHERE ic.circle = $1
                               AND NOT EXISTS (
                                 SELECT 1
                                 FROM context.item_members im
                                 JOIN context.circle_members cm
                                   ON cm.circle = $1 AND cm.user_id = im.user_id
                                 WHERE im.item_id = ic.item_id
                                   AND im.role = 'owner'
                                   AND im.user_id <> $2
                               )",
                        )
                        .bind(&circle)
                        .bind(caller_user_id.as_uuid())
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        let res = sqlx::query(
                            "DELETE FROM context.circle_members
                             WHERE circle = $1 AND user_id = context.acting_user_id()",
                        )
                        .bind(&circle)
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        if res.rows_affected() == 0 {
                            return Err(AppError::tool(
                                McpErrorCode::NotFound,
                                "You are not a member of this circle.",
                            ));
                        }

                        Ok(ManageCircleOutput {
                            circle,
                            action: action.as_str(),
                            description: Some(circle_row.get("description")),
                            auto_co_own: Some(circle_row.get("auto_co_own")),
                            archived_at: circle_row.get("archived_at"),
                            my_role: None,
                            members: Vec::new(),
                            detached_item_count: Some(detached_item_count),
                        })
                    }
                }
            })
        })
        .await?;

    json_success(&output)
}

// ============================================================================
// 15. manage_item_access
// ============================================================================

async fn load_item_acl(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    item_id: Uuid,
) -> Result<(Option<String>, Vec<ItemMemberInfo>, Vec<ItemCircleInfo>), AppError> {
    let my_access: Option<String> =
        sqlx::query_scalar("SELECT context.my_item_access_name($1::uuid)")
            .bind(item_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;

    if my_access.is_none() {
        return Ok((None, Vec::new(), Vec::new()));
    }

    let members: Vec<ItemMemberInfo> = sqlx::query(
        "SELECT u.username AS member, im.role, im.from_version
         FROM context.item_members im
         JOIN context.user_directory u ON u.id = im.user_id
         WHERE im.item_id = $1::uuid
         ORDER BY u.username",
    )
    .bind(item_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .into_iter()
    .map(|r| ItemMemberInfo {
        member: r.get("member"),
        role: r.get("role"),
        from_version: r.get("from_version"),
    })
    .collect();

    let circles: Vec<ItemCircleInfo> = sqlx::query(
        "SELECT circle, access, from_version
         FROM context.item_circles
         WHERE item_id = $1::uuid
         ORDER BY circle",
    )
    .bind(item_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .into_iter()
    .map(|r| ItemCircleInfo {
        circle: r.get("circle"),
        access: r.get("access"),
        from_version: r.get("from_version"),
    })
    .collect();

    Ok((my_access, members, circles))
}

pub async fn manage_item_access(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageItemAccessInput,
) -> Result<CallToolResult, AppError> {
    let item_id = parse_uuid(&input.id, "id")?;
    let reason = validate_reason(&input.reason)?;
    let action = input.action;
    let caller_user_id = auth.user_id;
    let caller_role = auth.db_role.as_str().to_string();
    let confirm_share_secret = input.confirm_share_secret.unwrap_or(false);

    let target_member = match input.member.as_deref() {
        None => None,
        Some(raw) => Some(normalize_member_role(raw, "member")?),
    };
    let target_circle = match input.circle.as_deref() {
        None => None,
        Some(raw) => Some(normalize_space(raw)?),
    };
    let role = input.role;
    let access = input.access;

    match action {
        ManageItemAccessAction::AddMember => {
            if target_circle.is_some() || access.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`circle` and `access` are not valid for `action: \"add_member\"`.",
                ));
            }
            if target_member.is_none() || role.is_none() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`member` and `role` are required for `action: \"add_member\"`.",
                ));
            }
        }
        ManageItemAccessAction::SetMemberRole => {
            if target_circle.is_some() || access.is_some() || input.confirm_share_secret.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`circle`, `access`, and `confirm_share_secret` are not valid for `action: \"set_member_role\"`.",
                ));
            }
            if target_member.is_none() || role.is_none() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`member` and `role` are required for `action: \"set_member_role\"`.",
                ));
            }
        }
        ManageItemAccessAction::RemoveMember => {
            if role.is_some()
                || target_circle.is_some()
                || access.is_some()
                || input.confirm_share_secret.is_some()
            {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`role`, `circle`, `access`, and `confirm_share_secret` are not valid for `action: \"remove_member\"`.",
                ));
            }
            let Some(ref m) = target_member else {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`member` is required for `action: \"remove_member\"`.",
                ));
            };
            if m == &caller_role {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Use `action: \"leave\"` to leave an item yourself.",
                ));
            }
        }
        ManageItemAccessAction::Leave => {
            if target_member.is_some()
                || role.is_some()
                || target_circle.is_some()
                || access.is_some()
                || input.confirm_share_secret.is_some()
            {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Omit `member`, `role`, `circle`, `access`, and `confirm_share_secret` for `action: \"leave\"`.",
                ));
            }
        }
        ManageItemAccessAction::LinkCircle => {
            if target_member.is_some() || role.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`member` and `role` are not valid for `action: \"link_circle\"`.",
                ));
            }
            if target_circle.is_none() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`circle` is required for `action: \"link_circle\"`.",
                ));
            }
        }
        ManageItemAccessAction::SetCircleAccess => {
            if target_member.is_some() || role.is_some() || input.confirm_share_secret.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`member`, `role`, and `confirm_share_secret` are not valid for `action: \"set_circle_access\"`.",
                ));
            }
            if target_circle.is_none() || access.is_none() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`circle` and `access` are required for `action: \"set_circle_access\"`.",
                ));
            }
        }
        ManageItemAccessAction::UnlinkCircle => {
            if target_member.is_some()
                || role.is_some()
                || access.is_some()
                || input.confirm_share_secret.is_some()
            {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`member`, `role`, `access`, and `confirm_share_secret` are not valid for `action: \"unlink_circle\"`.",
                ));
            }
            if target_circle.is_none() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`circle` is required for `action: \"unlink_circle\"`.",
                ));
            }
        }
    }

    let ctx = TxContext::read_write(
        auth.user_id,
        auth.actor.clone(),
        Some(reason),
        deps.pools.default_statement_timeout_ms(),
    );

    let output = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                // Plain SELECT (no FOR SHARE) on context.items and context.circles:
                // - In PostgreSQL, FOR SHARE evaluates FOR UPDATE RLS USING policies, which would hide rows
                //   from read-only item callers (returning NOT_FOUND instead of OWNER_ACCESS_REQUIRED) and
                //   block write-only (non-owner) circle members from linking their own items into a circle.
                // - The SECURITY DEFINER triggers (`trg_item_circles_before_write`, `trg_item_members_before_write`,
                //   `trg_item_circles_after_delete_space_sync`) acquire locks directly in canonical order
                //   (`circles -> items`) with zero lock inversion and zero SHARE -> UPDATE lock upgrade.
                let item_row = sqlx::query(
                    "SELECT
                       archived_at,
                       context.my_item_access(id) AS my_access,
                       pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let archived_at: Option<DateTime<Utc>> = item_row.get("archived_at");
                let my_access: i16 = item_row.get("my_access");
                let can_access_vault: bool = item_row.get("can_access_vault");

                let has_attached_secret = if can_access_vault {
                    let has_sec: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM vault.secrets WHERE item_id = $1::uuid)",
                    )
                    .bind(item_id)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    Some(has_sec)
                } else {
                    None
                };

                match action {
                    ManageItemAccessAction::AddMember => {
                        if my_access < 3 {
                            return Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only a document owner can share an item with another user.",
                            ));
                        }
                        if archived_at.is_some() {
                            return Err(AppError::tool(
                                McpErrorCode::ItemArchived,
                                "Archived items cannot be shared; restore the item first.",
                            ));
                        }
                        let member = target_member.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`member` is required.")
                        })?;
                        let new_role = role.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`role` is required.")
                        })?;

                        if has_attached_secret == Some(true) && !confirm_share_secret {
                            return Err(AppError::tool_with_details(
                                McpErrorCode::SecretShareConfirmationRequired,
                                format!(
                                    "This item has an attached `vault.secrets` entry. Granting `{member}` `{}` access will expose its secret (subject to their vault privilege). Confirm with the user and retry with `confirm_share_secret: true`.",
                                    new_role.as_str()
                                ),
                                json!({
                                    "item_id": item_id,
                                    "action": action.as_str(),
                                    "member": member,
                                    "role": new_role.as_str(),
                                    "has_secret": true,
                                }),
                            ));
                        }

                        let target_user_id: Option<Uuid> =
                            sqlx::query_scalar("SELECT context.resolve_user_id($1)")
                                .bind(&member)
                                .fetch_one(&mut **tx)
                                .await
                                .map_err(AppError::from_sqlx)?;
                        let Some(target_user_id) = target_user_id else {
                            return Err(AppError::tool(
                                McpErrorCode::InvalidInput,
                                "Target member does not exist or is disabled.",
                            ));
                        };

                        sqlx::query(
                            "INSERT INTO context.item_members (item_id, user_id, role)
                             VALUES ($1::uuid, $2, $3)",
                        )
                        .bind(item_id)
                        .bind(target_user_id)
                        .bind(new_role.as_str())
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                    }
                    ManageItemAccessAction::SetMemberRole => {
                        if my_access < 3 {
                            return Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only a document owner can change item member roles.",
                            ));
                        }
                        let member = target_member.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`member` is required.")
                        })?;
                        let new_role = role.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`role` is required.")
                        })?;

                        let member_row = sqlx::query(
                            "SELECT im.user_id, im.role
                             FROM context.item_members im
                             JOIN context.user_directory u ON u.id = im.user_id
                             WHERE im.item_id = $1::uuid AND u.username = $2",
                        )
                        .bind(item_id)
                        .bind(&member)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(
                                McpErrorCode::NotFound,
                                "Member does not have direct access to this item.",
                            )
                        })?;

                        let target_user_id: Uuid = member_row.get("user_id");
                        let current_role: String = member_row.get("role");

                        if current_role == "owner"
                            && target_user_id != caller_user_id.as_uuid()
                            && new_role != AclRole::Owner
                        {
                            return Err(AppError::tool(
                                McpErrorCode::CannotModifyCoOwner,
                                "Cannot demote another document owner; owners can only self-demote.",
                            ));
                        }

                        if current_role != new_role.as_str() {
                            let res = sqlx::query(
                                "UPDATE context.item_members
                                 SET role = $3
                                 WHERE item_id = $1::uuid AND user_id = $2",
                            )
                            .bind(item_id)
                            .bind(target_user_id)
                            .bind(new_role.as_str())
                            .execute(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;

                            if res.rows_affected() == 0 {
                                let recheck_role: Option<String> = sqlx::query_scalar(
                                    "SELECT role
                                     FROM context.item_members
                                     WHERE item_id = $1::uuid AND user_id = $2",
                                )
                                .bind(item_id)
                                .bind(target_user_id)
                                .fetch_optional(&mut **tx)
                                .await
                                .map_err(AppError::from_sqlx)?;

                                return match recheck_role.as_deref() {
                                    None => Err(AppError::tool(
                                        McpErrorCode::NotFound,
                                        "Member does not have direct access to this item.",
                                    )),
                                    Some("owner") if target_user_id != caller_user_id.as_uuid() => {
                                        Err(AppError::tool(
                                            McpErrorCode::CannotModifyCoOwner,
                                            "Cannot demote another document owner; owners can only self-demote.",
                                        ))
                                    }
                                    Some(_) => Err(AppError::tool(
                                        McpErrorCode::OwnerAccessRequired,
                                        "Only a document owner can change item member roles.",
                                    )),
                                };
                            }
                        }
                    }
                    ManageItemAccessAction::RemoveMember => {
                        if my_access < 3 {
                            return Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only a document owner can remove item members.",
                            ));
                        }
                        let member = target_member.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`member` is required.")
                        })?;

                        let member_row = sqlx::query(
                            "SELECT im.user_id, im.role
                             FROM context.item_members im
                             JOIN context.user_directory u ON u.id = im.user_id
                             WHERE im.item_id = $1::uuid AND u.username = $2",
                        )
                        .bind(item_id)
                        .bind(&member)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(
                                McpErrorCode::NotFound,
                                "Member does not have direct access to this item.",
                            )
                        })?;

                        let target_user_id: Uuid = member_row.get("user_id");
                        let current_role: String = member_row.get("role");

                        if current_role == "owner" {
                            return Err(AppError::tool(
                                McpErrorCode::CannotModifyCoOwner,
                                "Cannot remove another document owner; owners can only leave voluntarily.",
                            ));
                        }

                        let res = sqlx::query(
                            "DELETE FROM context.item_members
                             WHERE item_id = $1::uuid AND user_id = $2",
                        )
                        .bind(item_id)
                        .bind(target_user_id)
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        if res.rows_affected() == 0 {
                            let recheck_role: Option<String> = sqlx::query_scalar(
                                "SELECT role
                                 FROM context.item_members
                                 WHERE item_id = $1::uuid AND user_id = $2",
                            )
                            .bind(item_id)
                            .bind(target_user_id)
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;

                            return match recheck_role.as_deref() {
                                None => Err(AppError::tool(
                                    McpErrorCode::NotFound,
                                    "Member does not have direct access to this item.",
                                )),
                                Some("owner") => Err(AppError::tool(
                                    McpErrorCode::CannotModifyCoOwner,
                                    "Cannot remove another document owner; owners can only leave voluntarily.",
                                )),
                                Some(_) => Err(AppError::tool(
                                    McpErrorCode::OwnerAccessRequired,
                                    "Only a document owner can remove item members.",
                                )),
                            };
                        }
                    }
                    ManageItemAccessAction::Leave => {
                        let res = sqlx::query(
                            "DELETE FROM context.item_members
                             WHERE item_id = $1::uuid AND user_id = context.acting_user_id()",
                        )
                        .bind(item_id)
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        if res.rows_affected() == 0 {
                            return Err(AppError::tool(
                                McpErrorCode::NotFound,
                                "You do not have a direct membership row on this item.",
                            ));
                        }
                    }
                    ManageItemAccessAction::LinkCircle => {
                        if my_access < 3 {
                            return Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only a document owner can link an item to a circle.",
                            ));
                        }
                        if archived_at.is_some() {
                            return Err(AppError::tool(
                                McpErrorCode::ItemArchived,
                                "Archived items cannot be linked to circles; restore the item first.",
                            ));
                        }
                        let circle = target_circle.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`circle` is required.")
                        })?;
                        let link_access = access.unwrap_or(CircleLinkAccess::Write);

                        let circle_row = sqlx::query(
                            "SELECT archived_at, context.my_circle_access(name) AS circle_access
                             FROM context.circles
                             WHERE name = $1",
                        )
                        .bind(&circle)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(
                                McpErrorCode::SpaceAccessDenied,
                                format!("Circle `{circle}` was not found or you are not a member of it."),
                            )
                        })?;

                        let circle_archived: Option<DateTime<Utc>> = circle_row.get("archived_at");
                        if circle_archived.is_some() {
                            return Err(AppError::tool(
                                McpErrorCode::InvalidInput,
                                format!("Cannot link item to archived circle `{circle}`."),
                            ));
                        }
                        let circle_access: i16 = circle_row.get("circle_access");
                        if circle_access < 2 {
                            return Err(AppError::tool(
                                McpErrorCode::WriteAccessDenied,
                                format!("You need write or owner access in circle `{circle}` to link items to it."),
                            ));
                        }

                        if has_attached_secret == Some(true) && !confirm_share_secret {
                            return Err(AppError::tool_with_details(
                                McpErrorCode::SecretShareConfirmationRequired,
                                format!(
                                    "This item has an attached `vault.secrets` entry. Linking it to circle `{circle}` (`{}`) will expose its secret to vault-enabled members of `{circle}`. Confirm with the user and retry with `confirm_share_secret: true`.",
                                    link_access.as_str()
                                ),
                                json!({
                                    "item_id": item_id,
                                    "action": action.as_str(),
                                    "circle": circle,
                                    "access": link_access.as_str(),
                                    "has_secret": true,
                                }),
                            ));
                        }

                        sqlx::query(
                            "INSERT INTO context.item_circles (item_id, circle, access)
                             VALUES ($1::uuid, $2, $3)",
                        )
                        .bind(item_id)
                        .bind(&circle)
                        .bind(link_access.as_str())
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                    }
                    ManageItemAccessAction::SetCircleAccess => {
                        if my_access < 3 {
                            return Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only a document owner can update a circle link's access level.",
                            ));
                        }
                        let circle = target_circle.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`circle` is required.")
                        })?;
                        let link_access = access.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`access` is required.")
                        })?;

                        let res = sqlx::query(
                            "UPDATE context.item_circles
                             SET access = $3
                             WHERE item_id = $1::uuid AND circle = $2",
                        )
                        .bind(item_id)
                        .bind(&circle)
                        .bind(link_access.as_str())
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        if res.rows_affected() == 0 {
                            return Err(AppError::tool(
                                McpErrorCode::NotFound,
                                format!("Item is not linked to circle `{circle}`."),
                            ));
                        }
                    }
                    ManageItemAccessAction::UnlinkCircle => {
                        let circle = target_circle.ok_or_else(|| {
                            AppError::tool(McpErrorCode::InvalidInput, "`circle` is required.")
                        })?;

                        let exists: bool = sqlx::query_scalar(
                            "SELECT EXISTS (
                               SELECT 1 FROM context.item_circles
                               WHERE item_id = $1::uuid AND circle = $2
                             )",
                        )
                        .bind(item_id)
                        .bind(&circle)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        if !exists {
                            return Err(AppError::tool(
                                McpErrorCode::NotFound,
                                format!("Item is not linked to circle `{circle}`."),
                            ));
                        }

                        let circle_access: i16 = sqlx::query_scalar(
                            "SELECT context.my_circle_access($1)",
                        )
                        .bind(&circle)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        if my_access < 3 && circle_access < 3 {
                            return Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                format!(
                                    "Only a document owner or an owner of circle `{circle}` can unlink this item from `{circle}`."
                                ),
                            ));
                        }

                        let res = sqlx::query(
                            "DELETE FROM context.item_circles
                             WHERE item_id = $1::uuid AND circle = $2",
                        )
                        .bind(item_id)
                        .bind(&circle)
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        if res.rows_affected() == 0 {
                            let still_exists: bool = sqlx::query_scalar(
                                "SELECT EXISTS (
                                   SELECT 1 FROM context.item_circles
                                   WHERE item_id = $1::uuid AND circle = $2
                                 )",
                            )
                            .bind(item_id)
                            .bind(&circle)
                            .fetch_one(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;

                            return if still_exists {
                                Err(AppError::tool(
                                    McpErrorCode::OwnerAccessRequired,
                                    format!(
                                        "Only a document owner or an owner of circle `{circle}` can unlink this item from `{circle}`."
                                    ),
                                ))
                            } else {
                                Err(AppError::tool(
                                    McpErrorCode::NotFound,
                                    format!("Item is not linked to circle `{circle}`."),
                                ))
                            };
                        }
                    }
                }

                let (updated_access, members, circles) = load_item_acl(tx, item_id).await?;
                Ok(ManageItemAccessOutput {
                    item_id,
                    action: action.as_str(),
                    my_access: updated_access,
                    members,
                    circles,
                    has_attached_secret,
                })
            })
        })
        .await?;

    json_success(&output)
}

// ============================================================================
// 16. manage_item_links
// ============================================================================

pub async fn manage_item_links(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageItemLinksInput,
) -> Result<CallToolResult, AppError> {
    let from_id = parse_uuid(&input.from_id, "from_id")?;
    let to_id = parse_uuid(&input.to_id, "to_id")?;
    if from_id == to_id {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`from_id` and `to_id` must refer to different items.",
        ));
    }
    let relation = normalize_link_relation(&input.relation)?;
    let reason = validate_reason(&input.reason)?;
    let action = input.action;

    let note = match action {
        ManageItemLinksAction::Link => {
            let trimmed = input.note.unwrap_or_default().trim().to_string();
            if trimmed.chars().count() > MAX_LINK_NOTE_CHARS {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!("`note` exceeds maximum length of {MAX_LINK_NOTE_CHARS} characters."),
                ));
            }
            trimmed
        }
        ManageItemLinksAction::Unlink => {
            if input.note.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`note` is not valid for `action: \"unlink\"`.",
                ));
            }
            String::new()
        }
    };

    let ctx = TxContext::read_write(
        auth.user_id,
        auth.actor.clone(),
        Some(reason),
        deps.pools.default_statement_timeout_ms(),
    );

    let output = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                // Verify source item exists and caller has write/owner access (plain SELECT so read-only gets WriteAccessDenied).
                let from_access: Option<i16> = sqlx::query_scalar(
                    "SELECT context.my_item_access(id)
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(from_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                match from_access {
                    None => {
                        return Err(AppError::tool(
                            McpErrorCode::NotFound,
                            "Source item `from_id` not found.",
                        ));
                    }
                    Some(acc) if acc < 2 => {
                        return Err(AppError::tool(
                            McpErrorCode::WriteAccessDenied,
                            "You need write or owner access on `from_id` to manage its outgoing links.",
                        ));
                    }
                    Some(_) => {}
                }

                // Verify target item exists and is readable by caller.
                let to_exists: Option<i32> = sqlx::query_scalar(
                    "SELECT 1
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(to_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if to_exists.is_none() {
                    return Err(AppError::tool(
                        McpErrorCode::NotFound,
                        "Target item `to_id` not found.",
                    ));
                }

                match action {
                    ManageItemLinksAction::Link => {
                        let existing_note: Option<String> = sqlx::query_scalar(
                            "SELECT note
                             FROM context.item_links
                             WHERE from_id = $1::uuid AND to_id = $2::uuid AND relation = $3",
                        )
                        .bind(from_id)
                        .bind(to_id)
                        .bind(&relation)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        let saved_note: String = sqlx::query_scalar(
                            "INSERT INTO context.item_links (from_id, to_id, relation, note)
                             VALUES ($1::uuid, $2::uuid, $3, $4)
                             ON CONFLICT (from_id, to_id, relation) DO UPDATE
                               SET note = EXCLUDED.note
                             RETURNING note",
                        )
                        .bind(from_id)
                        .bind(to_id)
                        .bind(&relation)
                        .bind(&note)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        let changed = existing_note.as_deref() != Some(saved_note.as_str());
                        Ok(ManageItemLinksOutput {
                            action: action.as_str(),
                            from_id,
                            to_id,
                            relation,
                            note: Some(saved_note),
                            changed,
                        })
                    }
                    ManageItemLinksAction::Unlink => {
                        let res = sqlx::query(
                            "DELETE FROM context.item_links
                             WHERE from_id = $1::uuid AND to_id = $2::uuid AND relation = $3",
                        )
                        .bind(from_id)
                        .bind(to_id)
                        .bind(&relation)
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        if res.rows_affected() == 0 {
                            return Err(AppError::tool(
                                McpErrorCode::NotFound,
                                "Link not found.",
                            ));
                        }

                        Ok(ManageItemLinksOutput {
                            action: action.as_str(),
                            from_id,
                            to_id,
                            relation,
                            note: None,
                            changed: true,
                        })
                    }
                }
            })
        })
        .await?;

    json_success(&output)
}
