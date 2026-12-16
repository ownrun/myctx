use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, SecondsFormat, Utc};
use lifecontext_blobs::{BlobStore, StoreRegistry};
use lifecontext_core::config::Config;
use lifecontext_core::db::{DbPools, TxContext};
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::{
    AuthUser, BlobRef, CapabilityStore, FileLinkInfo, FileStorageKind, MintUploadRequest,
    UploadTarget,
};
use lifecontext_core::validated::{AuthScope, EffectiveScopes};
use lifecontext_files::{
    DirectUploadRequest, resolve_file_size, store_direct_upload, store_direct_upload_with_registry,
};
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
    MAX_THREAD_IMPORT_MESSAGES, SourceDraft, SourcesHandle, SyncAuditContext,
    query_source_import_stats, validate_and_normalize_base_url,
};
use lifecontext_store::circles::{
    self as circles_domain, AddItemMemberParams, CircleDetail, CircleDetailOptions,
    LinkItemCircleParams, MoveItemSpaceParams, load_members_by_circle,
};
use lifecontext_store::items::{
    self as items_domain, ExpiringItemsQuery, ExpiringSearchFilter, GetItemParams, ItemLookup,
    ItemSortOrder, SearchItemsQuery,
};
use lifecontext_store::secrets::{self as secrets_domain, SecretLookup, UpsertSecretParams};
use lifecontext_store::{
    ItemCircleRow, ItemMemberRow, MemberOrder, access_level_str, classify_file_storage,
    load_active_file_meta, load_my_circles, load_whoami, lock_active_item_for_share,
    require_vault_usage,
};
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::json;
use sqlx::Row;
use tokio::io::AsyncReadExt;
use uuid::Uuid;

use crate::schema::{
    ACCEPTED_UPLOAD_MIME_TYPES, ArchiveItemInput, ArchiveItemOutput, BulkArchiveOutput,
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
    normalize_link_relation, normalize_member_role, normalize_opt_space, normalize_search_aliases,
    normalize_space, normalize_tags, parse_email_status_filter, parse_opt_imap_date_filter,
    parse_opt_timestamp, parse_opt_uuid, parse_uuid, validate_body_offset, validate_external_key,
    validate_imap_folder, validate_imap_search_term, validate_opt_reason, validate_reason,
    validate_upload_filename,
};

#[derive(Clone)]
pub struct ToolDeps {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub caps: Arc<dyn CapabilityStore>,
    pub blobs: Arc<dyn BlobStore>,
    pub registry: Option<Arc<StoreRegistry>>,
    pub sources: Option<SourcesHandle>,
}

fn json_success<T: serde::Serialize>(val: &T) -> Result<CallToolResult, AppError> {
    let text = serde_json::to_string(val).map_err(|e| AppError::Internal(e.into()))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

fn require_scopes(auth: &AuthUser, required: &[AuthScope]) -> Result<(), AppError> {
    if required.iter().all(|&scope| auth.scopes.has(scope)) {
        Ok(())
    } else {
        Err(AppError::insufficient_scope(required))
    }
}

fn download_cap_scopes(auth: &AuthUser) -> EffectiveScopes {
    if auth.scopes.is_console_full() {
        EffectiveScopes::console_full()
    } else {
        EffectiveScopes::from_scopes([AuthScope::VaultRead]).unwrap_or_else(|_| auth.scopes.clone())
    }
}

fn upload_cap_scopes(auth: &AuthUser) -> EffectiveScopes {
    if auth.scopes.is_console_full() {
        EffectiveScopes::console_full()
    } else {
        EffectiveScopes::from_scopes([AuthScope::VaultRead, AuthScope::VaultWrite])
            .unwrap_or_else(|_| auth.scopes.clone())
    }
}

fn ro_ctx(deps: &ToolDeps, auth: &AuthUser) -> TxContext {
    TxContext::read_only(
        auth.user_id,
        auth.scopes.clone(),
        auth.actor.clone(),
        deps.pools.default_statement_timeout_ms(),
    )
    .with_credential_id(auth.credential_id.clone())
}

fn rw_ctx(deps: &ToolDeps, auth: &AuthUser, reason: String) -> TxContext {
    TxContext::read_write(
        auth.user_id,
        auth.scopes.clone(),
        auth.actor.clone(),
        Some(reason),
        deps.pools.default_statement_timeout_ms(),
    )
    .with_credential_id(auth.credential_id.clone())
}

fn invalid_input(msg: impl Into<String>) -> AppError {
    AppError::tool(McpErrorCode::InvalidInput, msg)
}

fn reject_if(cond: bool, msg: impl Into<String>) -> Result<(), AppError> {
    if cond {
        Err(invalid_input(msg))
    } else {
        Ok(())
    }
}

fn require_field<T>(opt: Option<T>, msg: impl Into<String>) -> Result<T, AppError> {
    opt.ok_or_else(|| invalid_input(msg))
}

fn map_item_members_mcp(rows: Vec<ItemMemberRow>) -> Vec<ItemMemberInfo> {
    rows.into_iter()
        .map(|m| ItemMemberInfo {
            member: m.member,
            role: m.role,
            from_version: m.from_version,
        })
        .collect()
}

fn map_item_circles_mcp(rows: Vec<ItemCircleRow>) -> Vec<ItemCircleInfo> {
    rows.into_iter()
        .map(|c| ItemCircleInfo {
            circle: c.circle,
            access: c.access,
            from_version: c.from_version,
        })
        .collect()
}

const MCP_CIRCLE_DETAIL: CircleDetailOptions =
    CircleDetailOptions::new(MemberOrder::UsernameAsc, false);

fn circle_detail_to_output(
    c: CircleDetail,
    action: &'static str,
    detached_item_count: Option<i64>,
) -> ManageCircleOutput {
    ManageCircleOutput {
        circle: c.name,
        action,
        description: Some(c.description),
        auto_co_own: Some(c.auto_co_own),
        archived_at: c.archived_at,
        my_role: c.my_role,
        members: c
            .members
            .into_iter()
            .map(|m| CircleMemberSummary {
                member: m.member,
                role: m.role,
            })
            .collect(),
        detached_item_count,
    }
}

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
    let expiring_within_days = input.expiring_within_days;

    let ctx = ro_ctx(deps, auth);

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
                        query: query.as_deref(),
                        space: space.as_deref(),
                        tags: tags.as_deref(),
                        include_archived,
                        include_archived_at: false,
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

    let map_link = |l: lifecontext_store::items::ItemLinkDetailRow| ItemLinkEntry {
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
        members: map_item_members_mcp(rec.members),
        circles: map_item_circles_mcp(rec.circles),
        links,
    };

    json_success(&item)
}

// ============================================================================
// 4. save_item
// ============================================================================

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

    let ctx = rw_ctx(deps, auth, reason);

    let aliases = input
        .search_aliases
        .as_deref()
        .map(normalize_search_aliases)
        .transpose()?;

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
            || aliases.is_some()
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

    let co_owners_supplied = input.co_owners.as_ref().is_some_and(|v| !v.is_empty());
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
    let tags = tags.unwrap_or_default();

    let out = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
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

// ============================================================================
// 6. archive_item (soft-archives item OR file)
// ============================================================================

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

// ============================================================================
// 7. get_file
// ============================================================================

pub async fn get_file(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetFileInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::VaultRead])?;
    let file_id = parse_uuid(&input.file_id, "file_id")?;
    let want_inline = input.inline_image.unwrap_or(false);

    let ctx = ro_ctx(deps, auth);

    let meta = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                load_active_file_meta(
                    tx,
                    file_id,
                    Some("Your account does not have vault access to read files."),
                )
                .await?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "File not found."))
            })
        })
        .await?;

    let storage = classify_file_storage(meta.raw.has_data, meta.raw.external_uri.as_deref());
    let size_bytes = resolve_file_size(
        deps.blobs.as_ref(),
        meta.raw.size_bytes,
        meta.raw.external_size_bytes,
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
                download_cap_scopes(auth),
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
                    if let Some(blob_ref) =
                        meta.raw.external_uri.as_deref().and_then(BlobRef::parse)
                    {
                        let persisted_size = meta
                            .raw
                            .external_size_bytes
                            .and_then(|v| u64::try_from(v).ok());
                        let expected_sha256 = if meta.raw.checksum.trim().is_empty() {
                            None
                        } else {
                            Some(meta.raw.checksum.as_str())
                        };
                        let range = deps
                            .blobs
                            .open_verified_full(&blob_ref, persisted_size, expected_sha256)
                            .await?;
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
                        auth.scopes.clone(),
                        auth.actor.clone(),
                        deps.pools.file_statement_timeout_ms(),
                    )
                    .with_credential_id(auth.credential_id.clone());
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
    require_scopes(auth, &[AuthScope::VaultRead, AuthScope::VaultWrite])?;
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

    let ctx = ro_ctx(deps, auth);

    let (space, item_title, replacing_file) = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                // Q1: Verify vault schema USAGE, vault.files write privileges, and vault:write scope.
                let priv_row = sqlx::query(
                    "SELECT
                       pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS has_vault_usage,
                       pg_catalog.has_table_privilege(current_user, 'vault.files', 'INSERT') AS can_insert,
                       pg_catalog.has_table_privilege(current_user, 'vault.files', 'UPDATE') AS can_update,
                       context.has_scope('vault:write') AS has_vault_write,
                       context.has_scope('context:read') AS has_context_read",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let has_vault_usage: bool = priv_row.get("has_vault_usage");
                let can_insert: bool = priv_row.get("can_insert");
                let can_update: bool = priv_row.get("can_update");
                let has_vault_write: bool = priv_row.get("has_vault_write");
                let has_context_read: bool = priv_row.get("has_context_read");
                if !has_vault_usage
                    || !has_vault_write
                    || !can_insert
                    || (replace_file_id.is_some() && !can_update)
                {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Token lacks required `vault.files` write privileges or scope.",
                    ));
                }

                // Q2: Verify active parent item & write access via `context.vault_parent_item_meta`
                // so `vault:read` + `vault:write` tokens work without `context:read`.
                let meta_row = sqlx::query(
                    "SELECT space, archived_at IS NOT NULL AS is_archived
                     FROM context.vault_parent_item_meta($1::uuid, true)",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let Some(meta_row) = meta_row else {
                    let readable = sqlx::query(
                        "SELECT 1 FROM context.vault_parent_item_meta($1::uuid, false)",
                    )
                    .bind(item_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    if readable.is_some() {
                        return Err(AppError::tool(
                            McpErrorCode::WriteAccessDenied,
                            "You only have read access to this item and cannot upload files to it.",
                        ));
                    }
                    return Err(AppError::tool(
                        McpErrorCode::NotFound,
                        "Active item not found.",
                    ));
                };

                if meta_row.get::<bool, _>("is_archived") {
                    return Err(AppError::tool(
                        McpErrorCode::NotFound,
                        "Active item not found.",
                    ));
                }

                let space: String = meta_row.get("space");
                let title: Option<String> = if has_context_read {
                    sqlx::query_scalar("SELECT title FROM context.items WHERE id = $1::uuid")
                        .bind(item_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                } else {
                    None
                };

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

                Ok((space, title, replacing))
            })
        })
        .await?;

    let (token, expires_at) = deps.caps.mint_upload(MintUploadRequest {
        item_id,
        item_title: item_title.clone().unwrap_or_default(),
        space: space.clone(),
        user_id: auth.user_id,
        db_role: auth.db_role.clone(),
        actor: auth.actor.clone(),
        scopes: upload_cap_scopes(auth),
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
    require_scopes(auth, &[AuthScope::VaultRead, AuthScope::VaultWrite])?;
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

    let req = DirectUploadRequest {
        item_id,
        filename,
        bytes,
        mime_type,
        is_text,
        description,
        replace_file_id,
        reason,
    };
    let uploaded = if let Some(ref registry) = deps.registry {
        store_direct_upload_with_registry(&deps.pools, registry, &deps.config.files, auth, req)
            .await?
    } else {
        store_direct_upload(&deps.pools, &deps.blobs, &deps.config.files, auth, req).await?
    };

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
    require_scopes(auth, &[AuthScope::VaultRead])?;

    let parsed_id = parse_opt_uuid(input.id.as_deref(), "id")?;
    let lookup = match (
        parsed_id,
        input.space.as_deref(),
        input.external_key.as_deref(),
    ) {
        (Some(id), None, None) => SecretLookup::ById(id),
        (None, Some(sp), Some(ext)) => {
            require_scopes(auth, &[AuthScope::ContextRead, AuthScope::VaultRead])?;
            SecretLookup::ByExternalKey {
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

    let ctx = rw_ctx(deps, auth, reason);

    let revealed =
        secrets_domain::reveal_secret(&deps.pools, &ctx, lookup, requested_version, true).await?;

    json_success(&GetSecretOutput {
        item_id: revealed.item_id,
        space: revealed.space,
        title: revealed.title,
        ends_on: revealed.ends_on,
        version: revealed.version,
        latest_version: revealed.latest_version,
        versions_available: revealed.versions_available,
        is_historical: revealed.is_historical,
        secret: revealed.data,
        updated_at: revealed.updated_at,
        updated_by: revealed.updated_by,
        actor_app: revealed.actor_app,
        change_reason: revealed.change_reason,
        changed_fields: revealed.changed_fields,
    })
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
    require_scopes(auth, &[AuthScope::VaultRead, AuthScope::VaultWrite])?;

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

    let ctx = rw_ctx(deps, auth, reason);

    let saved = secrets_domain::upsert_secret(
        &deps.pools,
        &ctx,
        UpsertSecretParams {
            item_id,
            secret_value,
            merge,
            expected_version,
        },
    )
    .await?;

    json_success(&SetSecretOutput {
        item_id: saved.item_id,
        version: saved.version,
        outcome: saved.outcome,
        changed: saved.changed,
        keys: saved.keys,
        merge: saved.merge,
        updated_at: saved.updated_at,
        updated_by: saved.updated_by,
    })
}

// ============================================================================
// 11. Unified External Sources Tools
// ============================================================================

fn require_sources(deps: &ToolDeps) -> Result<&SourcesHandle, AppError> {
    deps.sources.as_ref().ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            "Data sources are not enabled on this server.",
        )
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
    require_scopes(auth, &[AuthScope::SourcesRead])?;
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
    require_scopes(auth, &[AuthScope::SourcesRead])?;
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
    require_scopes(
        auth,
        &[
            AuthScope::SourcesRead,
            AuthScope::SourcesWrite,
            AuthScope::ContextRead,
            AuthScope::ContextWrite,
        ],
    )?;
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
        auth_key_id: auth.credential_id.as_deref(),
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
    require_scopes(auth, &[AuthScope::SourcesRead, AuthScope::SourcesWrite])?;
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
                    auth_key_id: auth.credential_id.as_deref(),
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
                        auth_key_id: auth.credential_id.as_deref(),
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
                auth_key_id: auth.credential_id.as_deref(),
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
                auth_key_id: auth.credential_id.as_deref(),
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

pub async fn manage_circle(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageCircleInput,
) -> Result<CallToolResult, AppError> {
    let action = input.action;
    match action {
        ManageCircleAction::List => require_scopes(auth, &[AuthScope::ContextRead])?,
        ManageCircleAction::Create
        | ManageCircleAction::Update
        | ManageCircleAction::Archive
        | ManageCircleAction::Restore => {
            require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
        }
        ManageCircleAction::Invite
        | ManageCircleAction::SetRole
        | ManageCircleAction::Remove
        | ManageCircleAction::Leave => {
            require_scopes(auth, &[AuthScope::ContextRead, AuthScope::SharingWrite])?;
        }
    }
    let caller_user_id = auth.user_id;
    let caller_role = auth.db_role.as_str().to_string();

    if action == ManageCircleAction::List {
        reject_if(
            input.circle.is_some()
                || input.description.is_some()
                || input.auto_co_own.is_some()
                || input.member.is_some()
                || input.role.is_some(),
            "Only `include_archived` (optional) is valid for `action: \"list\"`.",
        )?;
        let _ = validate_opt_reason(input.reason.as_deref())?;
        let include_archived = input.include_archived.unwrap_or(true);
        let known_users = circles_domain::list_known_users(&deps.pools).await?;
        let ro = ro_ctx(deps, auth);

        let circles: Vec<CircleSummary> = circles_domain::list_circles(
            &deps.pools,
            &ro,
            caller_user_id,
            include_archived,
            false,
            MemberOrder::UsernameAsc,
        )
        .await?
        .into_iter()
        .map(|c| CircleSummary {
            name: c.name,
            description: c.description,
            my_role: c.my_role.unwrap_or_default(),
            auto_co_own: c.auto_co_own,
            member_count: c.member_count,
            item_count: c.item_count.unwrap_or(0),
            members: c
                .members
                .into_iter()
                .map(|m| CircleMemberSummary {
                    member: m.member,
                    role: m.role,
                })
                .collect(),
            archived_at: c.archived_at,
        })
        .collect();

        return json_success(&ManageCircleListOutput {
            action: action.as_str(),
            circles,
            known_users,
        });
    }

    reject_if(
        input.include_archived.is_some(),
        "`include_archived` is only valid for `action: \"list\"`.",
    )?;
    let act = action.as_str();
    let circle = normalize_space(require_field(
        input.circle.as_deref(),
        format!("`circle` is required for `action: \"{act}\"`."),
    )?)?;
    let reason = validate_reason(require_field(
        input.reason.as_deref(),
        format!("`reason` is required for `action: \"{act}\"`."),
    )?)?;
    let description = match input.description {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            reject_if(
                trimmed.chars().count() > MAX_DESCRIPTION_CHARS,
                format!(
                    "`description` exceeds maximum length of {MAX_DESCRIPTION_CHARS} characters."
                ),
            )?;
            Some(trimmed)
        }
    };
    let auto_co_own = input.auto_co_own;
    let role = input.role;
    let target_member = input
        .member
        .as_deref()
        .map(|raw| normalize_member_role(raw, "member"))
        .transpose()?;
    let ctx = rw_ctx(deps, auth, reason);

    let output = match action {
        ManageCircleAction::List => {
            return Err(AppError::Internal(anyhow::anyhow!(
                "ManageCircleAction::List handled above"
            )));
        }
        ManageCircleAction::Create => {
            reject_if(
                target_member.is_some() || role.is_some(),
                "`member` and `role` are not valid for `action: \"create\"`.",
            )?;
            let detail = circles_domain::create_circle(
                &deps.pools,
                &ctx,
                caller_user_id,
                circle,
                description.unwrap_or_default(),
                auto_co_own.unwrap_or(false),
                MCP_CIRCLE_DETAIL,
            )
            .await?;
            circle_detail_to_output(detail, act, None)
        }
        ManageCircleAction::Update => {
            reject_if(
                target_member.is_some() || role.is_some(),
                "`member` and `role` are not valid for `action: \"update\"`.",
            )?;
            reject_if(
                description.is_none() && auto_co_own.is_none(),
                "Provide `description` and/or `auto_co_own` for `action: \"update\"`.",
            )?;
            let detail = circles_domain::update_circle(
                &deps.pools,
                &ctx,
                caller_user_id,
                circle,
                description,
                auto_co_own,
                McpErrorCode::InvalidInput,
                MCP_CIRCLE_DETAIL,
            )
            .await?;
            circle_detail_to_output(detail, act, None)
        }
        ManageCircleAction::Archive | ManageCircleAction::Restore => {
            reject_if(
                description.is_some()
                    || auto_co_own.is_some()
                    || target_member.is_some()
                    || role.is_some(),
                format!(
                    "`description`, `auto_co_own`, `member`, and `role` are not valid for `action: \"{act}\"`."
                ),
            )?;
            let detail = circles_domain::set_circle_archived(
                &deps.pools,
                &ctx,
                caller_user_id,
                circle,
                action == ManageCircleAction::Archive,
                MCP_CIRCLE_DETAIL,
            )
            .await?;
            circle_detail_to_output(detail, act, None)
        }
        ManageCircleAction::Invite | ManageCircleAction::SetRole => {
            reject_if(
                description.is_some() || auto_co_own.is_some(),
                format!("`description` and `auto_co_own` are not valid for `action: \"{act}\"`."),
            )?;
            let (Some(member), Some(new_role)) = (target_member, role) else {
                return Err(invalid_input(format!(
                    "`member` and `role` are required for `action: \"{act}\"`."
                )));
            };
            let detail = if action == ManageCircleAction::Invite {
                circles_domain::invite_circle_member(
                    &deps.pools,
                    &ctx,
                    caller_user_id,
                    circle,
                    member,
                    new_role.as_str(),
                    McpErrorCode::InvalidInput,
                    MCP_CIRCLE_DETAIL,
                )
                .await?
            } else {
                circles_domain::set_circle_member_role(
                    &deps.pools,
                    &ctx,
                    caller_user_id,
                    circle,
                    member,
                    new_role.as_str(),
                    McpErrorCode::InvalidInput,
                    MCP_CIRCLE_DETAIL,
                )
                .await?
            };
            circle_detail_to_output(detail, act, None)
        }
        ManageCircleAction::Remove => {
            reject_if(
                description.is_some() || auto_co_own.is_some() || role.is_some(),
                "`description`, `auto_co_own`, and `role` are not valid for `action: \"remove\"`.",
            )?;
            let member = require_field(
                target_member,
                "`member` is required for `action: \"remove\"`.",
            )?;
            reject_if(
                member == caller_role,
                "Use `action: \"leave\"` to leave a circle yourself.",
            )?;
            let removed = circles_domain::remove_circle_member(
                &deps.pools,
                &ctx,
                caller_user_id,
                circle,
                member,
                McpErrorCode::InvalidInput,
                MCP_CIRCLE_DETAIL,
            )
            .await?;
            circle_detail_to_output(removed.circle, act, Some(removed.detached_item_count))
        }
        ManageCircleAction::Leave => {
            reject_if(
                description.is_some()
                    || auto_co_own.is_some()
                    || target_member.is_some()
                    || role.is_some(),
                "`description`, `auto_co_own`, `member`, and `role` are not valid for `action: \"leave\"`.",
            )?;
            let left =
                circles_domain::leave_circle(&deps.pools, &ctx, caller_user_id, circle).await?;
            ManageCircleOutput {
                circle: left.name,
                action: act,
                description: Some(left.description),
                auto_co_own: Some(left.auto_co_own),
                archived_at: left.archived_at,
                my_role: None,
                members: Vec::new(),
                detached_item_count: Some(left.detached_item_count),
            }
        }
    };

    json_success(&output)
}

// ============================================================================
// 15. manage_item_access
// ============================================================================

pub async fn manage_item_access(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageItemAccessInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::SharingWrite])?;
    let item_id = parse_uuid(&input.id, "id")?;
    let reason = validate_reason(&input.reason)?;
    let action = input.action;
    let act = action.as_str();
    let caller_user_id = auth.user_id;
    let caller_role = auth.db_role.as_str().to_string();
    let confirm_share_secret = input.confirm_share_secret.unwrap_or(false);

    let target_member = input
        .member
        .as_deref()
        .map(|raw| normalize_member_role(raw, "member"))
        .transpose()?;
    let target_circle = input.circle.as_deref().map(normalize_space).transpose()?;
    let role = input.role;
    let access = input.access;
    let ctx = rw_ctx(deps, auth, reason);

    let acl = match action {
        ManageItemAccessAction::AddMember => {
            reject_if(
                target_circle.is_some() || access.is_some(),
                "`circle` and `access` are not valid for `action: \"add_member\"`.",
            )?;
            let (Some(member), Some(new_role)) = (target_member, role) else {
                return Err(invalid_input(
                    "`member` and `role` are required for `action: \"add_member\"`.",
                ));
            };
            circles_domain::add_item_member(
                &deps.pools,
                &ctx,
                AddItemMemberParams {
                    item_id,
                    member,
                    role: new_role.as_str(),
                    confirm_share_secret,
                    confirm_action: Some(act),
                    member_order: MemberOrder::UsernameAsc,
                },
            )
            .await?
        }
        ManageItemAccessAction::SetMemberRole => {
            reject_if(
                target_circle.is_some() || access.is_some() || input.confirm_share_secret.is_some(),
                "`circle`, `access`, and `confirm_share_secret` are not valid for `action: \"set_member_role\"`.",
            )?;
            let (Some(member), Some(new_role)) = (target_member, role) else {
                return Err(invalid_input(
                    "`member` and `role` are required for `action: \"set_member_role\"`.",
                ));
            };
            circles_domain::set_item_member_role(
                &deps.pools,
                &ctx,
                caller_user_id,
                item_id,
                member,
                new_role.as_str(),
                MemberOrder::UsernameAsc,
            )
            .await?
        }
        ManageItemAccessAction::RemoveMember => {
            reject_if(
                role.is_some()
                    || target_circle.is_some()
                    || access.is_some()
                    || input.confirm_share_secret.is_some(),
                "`role`, `circle`, `access`, and `confirm_share_secret` are not valid for `action: \"remove_member\"`.",
            )?;
            let member = require_field(
                target_member,
                "`member` is required for `action: \"remove_member\"`.",
            )?;
            reject_if(
                member == caller_role,
                "Use `action: \"leave\"` to leave an item yourself.",
            )?;
            circles_domain::remove_item_member(
                &deps.pools,
                &ctx,
                item_id,
                member,
                MemberOrder::UsernameAsc,
            )
            .await?
        }
        ManageItemAccessAction::Leave => {
            reject_if(
                target_member.is_some()
                    || role.is_some()
                    || target_circle.is_some()
                    || access.is_some()
                    || input.confirm_share_secret.is_some(),
                "Omit `member`, `role`, `circle`, `access`, and `confirm_share_secret` for `action: \"leave\"`.",
            )?;
            circles_domain::leave_item(&deps.pools, &ctx, item_id, MemberOrder::UsernameAsc).await?
        }
        ManageItemAccessAction::LinkCircle => {
            reject_if(
                target_member.is_some() || role.is_some(),
                "`member` and `role` are not valid for `action: \"link_circle\"`.",
            )?;
            let circle = require_field(
                target_circle,
                "`circle` is required for `action: \"link_circle\"`.",
            )?;
            let link_access = access.unwrap_or(CircleLinkAccess::Write);
            circles_domain::link_item_circle(
                &deps.pools,
                &ctx,
                LinkItemCircleParams {
                    item_id,
                    circle,
                    access: link_access.as_str(),
                    confirm_share_secret,
                    confirm_action: Some(act),
                    archived_circle_code: McpErrorCode::InvalidInput,
                    member_order: MemberOrder::UsernameAsc,
                },
            )
            .await?
        }
        ManageItemAccessAction::SetCircleAccess => {
            reject_if(
                target_member.is_some() || role.is_some() || input.confirm_share_secret.is_some(),
                "`member`, `role`, and `confirm_share_secret` are not valid for `action: \"set_circle_access\"`.",
            )?;
            let (Some(circle), Some(link_access)) = (target_circle, access) else {
                return Err(invalid_input(
                    "`circle` and `access` are required for `action: \"set_circle_access\"`.",
                ));
            };
            circles_domain::set_item_circle_access(
                &deps.pools,
                &ctx,
                item_id,
                circle,
                link_access.as_str(),
                MemberOrder::UsernameAsc,
            )
            .await?
        }
        ManageItemAccessAction::UnlinkCircle => {
            reject_if(
                target_member.is_some()
                    || role.is_some()
                    || access.is_some()
                    || input.confirm_share_secret.is_some(),
                "`member`, `role`, `access`, and `confirm_share_secret` are not valid for `action: \"unlink_circle\"`.",
            )?;
            let circle = require_field(
                target_circle,
                "`circle` is required for `action: \"unlink_circle\"`.",
            )?;
            circles_domain::unlink_item_circle(
                &deps.pools,
                &ctx,
                item_id,
                circle,
                MemberOrder::UsernameAsc,
            )
            .await?
        }
    };

    json_success(&ManageItemAccessOutput {
        item_id: acl.item_id,
        action: act,
        my_access: acl.my_access,
        members: map_item_members_mcp(acl.members),
        circles: map_item_circles_mcp(acl.circles),
        has_attached_secret: acl.has_attached_secret,
    })
}

// ============================================================================
// 16. manage_item_links
// ============================================================================

pub async fn manage_item_links(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageItemLinksInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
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

    let ctx = rw_ctx(deps, auth, reason);

    let output = match action {
        ManageItemLinksAction::Link => {
            let saved = items_domain::upsert_item_link(
                &deps.pools,
                &ctx,
                from_id,
                to_id,
                relation,
                note,
                false,
            )
            .await?;
            ManageItemLinksOutput {
                action: action.as_str(),
                from_id: saved.from_id,
                to_id: saved.to_id,
                relation: saved.relation,
                note: Some(saved.note),
                changed: saved.changed,
            }
        }
        ManageItemLinksAction::Unlink => {
            items_domain::delete_item_link(
                &deps.pools,
                &ctx,
                from_id,
                to_id,
                relation.clone(),
                false,
                true,
            )
            .await?;
            ManageItemLinksOutput {
                action: action.as_str(),
                from_id,
                to_id,
                relation,
                note: None,
                changed: true,
            }
        }
    };

    json_success(&output)
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use lifecontext_core::config::{Config, DbRole, RuntimeSecrets};
    use lifecontext_core::validated::UserId;
    use sqlx::postgres::PgPoolOptions;

    use super::*;
    use crate::schema::AclRole;

    fn test_deps(allow_secrets: bool) -> anyhow::Result<(ToolDeps, std::path::PathBuf)> {
        let blob_dir = std::env::temp_dir().join(format!("lc-mcp-tools-test-{}", Uuid::now_v7()));
        let toml = format!(
            r#"
[server]
public_base_url = "https://ctx.example.com"
allow_secrets = {allow_secrets}

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "lifecontext-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "sharing:write", "vault:read", "vault:write", "sources:read", "sources:write"]
required_scopes = ["context:read"]

[files]
blob_dir = "{}"
"#,
            blob_dir.display()
        );
        let secrets = RuntimeSecrets::empty_for_db_url(
            "postgres://lifecontext_mcp:pw@127.0.0.1:5432/context",
        );
        let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
        let main_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let file_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let pools = DbPools::from_pools(main_pool, file_pool, 10_000, 30_000);
        let blobs: Arc<dyn BlobStore> =
            Arc::new(lifecontext_blobs::LocalFsBlobStore::open(blob_dir.clone())?);
        let caps: Arc<dyn CapabilityStore> = Arc::new(
            lifecontext_files::InMemoryCapabilityStore::from_config(&config.files),
        );
        Ok((
            ToolDeps {
                config,
                pools,
                caps,
                blobs,
                registry: None,
                sources: None,
            },
            blob_dir,
        ))
    }

    fn auth_with_scopes(scopes: &[AuthScope]) -> anyhow::Result<AuthUser> {
        Ok(AuthUser {
            user_id: UserId::from_non_nil(Uuid::now_v7())?,
            subject: "sub-alice".to_string(),
            issuer: "https://id.ts.example.com/auth/v1".to_string(),
            db_role: DbRole::parse("alice")?,
            client_id: "claude-client".to_string(),
            actor: "claude-mcp".to_string(),
            scopes: EffectiveScopes::from_scopes(scopes.iter().copied())?,
            credential_id: Some("jti-123".to_string()),
        })
    }

    fn assert_insufficient_scope(err: AppError, expected: &[&str]) -> anyhow::Result<()> {
        let payload = err.mcp_error_payload();
        assert_eq!(payload.error.code, McpErrorCode::InsufficientScope);
        let details = payload
            .error
            .details
            .context("expected required_scopes details")?;
        let got: Vec<&str> = details["required_scopes"]
            .as_array()
            .context("required_scopes array")?
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(got, expected);
        Ok(())
    }

    #[tokio::test]
    async fn tool_handlers_enforce_exact_scope_matrix_before_db_access() -> anyhow::Result<()> {
        let (deps_secrets, dir1) = test_deps(true)?;
        let (deps_no_secrets, dir2) = test_deps(false)?;

        let ctx_read = auth_with_scopes(&[AuthScope::ContextRead])?;
        let ctx_rw = auth_with_scopes(&[AuthScope::ContextRead, AuthScope::ContextWrite])?;
        let vault_read = auth_with_scopes(&[AuthScope::VaultRead])?;

        // 1. orient / search_items / get_item require context:read
        let err = orient(
            &deps_secrets,
            &vault_read,
            OrientInput {
                space: None,
                recent_limit: None,
                catalog_limit: None,
                expiring_days: None,
            },
        )
        .await
        .err()
        .context("orient must reject vault-only token")?;
        assert_insufficient_scope(err, &["context:read"])?;

        let err = search_items(
            &deps_secrets,
            &vault_read,
            SearchItemsInput {
                query: None,
                space: None,
                tags: None,
                expiring_within_days: None,
                include_overdue: None,
                include_archived: None,
                limit: None,
            },
        )
        .await
        .err()
        .context("search_items must reject vault-only token")?;
        assert_insufficient_scope(err, &["context:read"])?;

        let err = get_item(
            &deps_secrets,
            &vault_read,
            GetItemInput {
                id: Some(Uuid::now_v7().to_string()),
                space: None,
                external_key: None,
                include_archived: None,
                version: None,
                body_offset: None,
                max_body_chars: None,
            },
        )
        .await
        .err()
        .context("get_item must reject vault-only token")?;
        assert_insufficient_scope(err, &["context:read"])?;

        // 2. save_item requires context:read + context:write (+ sharing:write for co_owners)
        let err = save_item(
            &deps_secrets,
            &ctx_read,
            SaveItemInput {
                id: None,
                expected_version: None,
                space: None,
                title: Some("Note".to_string()),
                body: None,
                tags: None,
                search_aliases: None,
                external_key: None,
                starts_on: None,
                ends_on: None,
                clear_fields: None,
                circles: None,
                co_owners: None,
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("save_item must reject read-only token")?;
        assert_insufficient_scope(err, &["context:read", "context:write"])?;

        let err = save_item(
            &deps_secrets,
            &ctx_rw,
            SaveItemInput {
                id: None,
                expected_version: None,
                space: None,
                title: Some("Shared Note".to_string()),
                body: None,
                tags: None,
                search_aliases: None,
                external_key: None,
                starts_on: None,
                ends_on: None,
                clear_fields: None,
                circles: None,
                co_owners: Some(vec!["bob".to_string()]),
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("save_item with co_owners must require sharing:write")?;
        assert_insufficient_scope(err, &["context:read", "context:write", "sharing:write"])?;

        // 3. manage_item & manage_item_links
        let err = manage_item(
            &deps_secrets,
            &ctx_read,
            ManageItemInput {
                action: ManageItemAction::Archive,
                id: Some(Uuid::now_v7().to_string()),
                expected_version: Some(1),
                file_id: None,
                ids: None,
                target_space: None,
                confirm_share_secret: None,
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("manage_item must reject read-only token")?;
        assert_insufficient_scope(err, &["context:read", "context:write"])?;

        let err = manage_item(
            &deps_secrets,
            &ctx_rw,
            ManageItemInput {
                action: ManageItemAction::Archive,
                id: None,
                expected_version: None,
                file_id: Some(Uuid::now_v7().to_string()),
                ids: None,
                target_space: None,
                confirm_share_secret: None,
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("manage_item file archive must require vault:write")?;
        assert_insufficient_scope(
            err,
            &["context:read", "context:write", "vault:read", "vault:write"],
        )?;

        let err = manage_item_links(
            &deps_secrets,
            &ctx_read,
            ManageItemLinksInput {
                action: ManageItemLinksAction::Link,
                from_id: Uuid::now_v7().to_string(),
                to_id: Uuid::now_v7().to_string(),
                relation: "related_to".to_string(),
                note: None,
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("manage_item_links must reject read-only token")?;
        assert_insufficient_scope(err, &["context:read", "context:write"])?;

        // 4. manage_circle per-action scopes & manage_item_access
        let err = manage_circle(
            &deps_secrets,
            &vault_read,
            ManageCircleInput {
                action: ManageCircleAction::List,
                include_archived: None,
                circle: None,
                description: None,
                auto_co_own: None,
                member: None,
                role: None,
                reason: None,
            },
        )
        .await
        .err()
        .context("manage_circle list must require context:read")?;
        assert_insufficient_scope(err, &["context:read"])?;

        let err = manage_circle(
            &deps_secrets,
            &ctx_read,
            ManageCircleInput {
                action: ManageCircleAction::Create,
                include_archived: None,
                circle: Some("family".to_string()),
                description: None,
                auto_co_own: None,
                member: None,
                role: None,
                reason: Some("test".to_string()),
            },
        )
        .await
        .err()
        .context("manage_circle create must require context:write")?;
        assert_insufficient_scope(err, &["context:read", "context:write"])?;

        let err = manage_circle(
            &deps_secrets,
            &ctx_rw,
            ManageCircleInput {
                action: ManageCircleAction::Invite,
                include_archived: None,
                circle: Some("family".to_string()),
                description: None,
                auto_co_own: None,
                member: Some("bob".to_string()),
                role: Some(AclRole::Write),
                reason: Some("test".to_string()),
            },
        )
        .await
        .err()
        .context("manage_circle invite must require sharing:write")?;
        assert_insufficient_scope(err, &["context:read", "sharing:write"])?;

        let err = manage_item_access(
            &deps_secrets,
            &ctx_rw,
            ManageItemAccessInput {
                action: ManageItemAccessAction::AddMember,
                id: Uuid::now_v7().to_string(),
                member: Some("bob".to_string()),
                role: Some(AclRole::Read),
                circle: None,
                access: None,
                confirm_share_secret: None,
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("manage_item_access must require sharing:write")?;
        assert_insufficient_scope(err, &["context:read", "sharing:write"])?;

        // 5. Vault file & secret scopes
        let err = get_file(
            &deps_secrets,
            &ctx_rw,
            GetFileInput {
                file_id: Uuid::now_v7().to_string(),
                inline_image: None,
            },
        )
        .await
        .err()
        .context("get_file must require vault:read")?;
        assert_insufficient_scope(err, &["vault:read"])?;

        let err = create_upload_link(
            &deps_secrets,
            &vault_read,
            CreateUploadLinkInput {
                item_id: Uuid::now_v7().to_string(),
                description: None,
                replace_file_id: None,
                reason: None,
            },
        )
        .await
        .err()
        .context("create_upload_link must require vault:write")?;
        assert_insufficient_scope(err, &["vault:read", "vault:write"])?;

        let err = upload_file(
            &deps_secrets,
            &vault_read,
            UploadFileInput {
                item_id: Uuid::now_v7().to_string(),
                filename: "note.txt".to_string(),
                content_text: Some("hi".to_string()),
                content_base64: None,
                mime_type: None,
                description: None,
                replace_file_id: None,
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("upload_file must require vault:write")?;
        assert_insufficient_scope(err, &["vault:read", "vault:write"])?;

        // allow_secrets = false returns VaultAccessDenied (NOT InsufficientScope)
        let err = get_secret(
            &deps_no_secrets,
            &ctx_rw,
            GetSecretInput {
                id: Some(Uuid::now_v7().to_string()),
                space: None,
                external_key: None,
                version: None,
                reason: None,
            },
        )
        .await
        .err()
        .context("get_secret disabled must fail")?;
        assert_eq!(
            err.mcp_error_payload().error.code,
            McpErrorCode::VaultAccessDenied
        );

        let err = get_secret(
            &deps_secrets,
            &ctx_rw,
            GetSecretInput {
                id: Some(Uuid::now_v7().to_string()),
                space: None,
                external_key: None,
                version: None,
                reason: None,
            },
        )
        .await
        .err()
        .context("get_secret by id must require vault:read")?;
        assert_insufficient_scope(err, &["vault:read"])?;

        let err = get_secret(
            &deps_secrets,
            &vault_read,
            GetSecretInput {
                id: None,
                space: Some("alice".to_string()),
                external_key: Some("passport".to_string()),
                version: None,
                reason: None,
            },
        )
        .await
        .err()
        .context("get_secret by external_key must require context:read + vault:read")?;
        assert_insufficient_scope(err, &["context:read", "vault:read"])?;

        let err = set_secret(
            &deps_secrets,
            &vault_read,
            SetSecretInput {
                id: Uuid::now_v7().to_string(),
                secret: serde_json::Map::new(),
                merge: None,
                expected_version: None,
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("set_secret must require vault:write")?;
        assert_insufficient_scope(err, &["vault:read", "vault:write"])?;

        // Capability scope narrowing
        let dl_scopes = download_cap_scopes(&auth_with_scopes(&[
            AuthScope::ContextRead,
            AuthScope::VaultRead,
            AuthScope::VaultWrite,
        ])?);
        assert!(dl_scopes.has(AuthScope::VaultRead));
        assert!(!dl_scopes.has(AuthScope::VaultWrite));
        assert!(!dl_scopes.has(AuthScope::ContextRead));

        let ul_scopes = upload_cap_scopes(&auth_with_scopes(&[
            AuthScope::ContextRead,
            AuthScope::VaultRead,
            AuthScope::VaultWrite,
        ])?);
        assert!(ul_scopes.has(AuthScope::VaultRead));
        assert!(ul_scopes.has(AuthScope::VaultWrite));
        assert!(!ul_scopes.has(AuthScope::ContextRead));

        let _ = std::fs::remove_dir_all(&dir1);
        let _ = std::fs::remove_dir_all(&dir2);
        Ok(())
    }
}
