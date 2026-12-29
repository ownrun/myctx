use std::collections::HashMap;

use myctx_access::circles::{list_circles, list_known_users};
use myctx_access::{MemberOrder, my_level};
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_plugins::query_plugin_import_stats;
use myctx_plugins::store::list_user_plugins;
use myctx_search::documents::{
    DEFAULT_EXPIRING_DAYS, DocumentSortOrder, ExpiringDocumentsQuery, ExpiringSearchFilter,
    MAX_EXPIRING_FILTER_DAYS, SEARCH_CANDIDATES, SearchDocumentsQuery, query_expiring_documents,
    query_search_documents,
};
use myctx_search::files::{FileFilter, FileSearch, browse_files};
use myctx_search::orientation::orientation;
use myctx_search::shared::shared_with_person;
use myctx_types::{
    AuthScope, ImapFolder, MAX_QUERY_CHARS, PluginKind, PluginUuid, RecordKind, RecordPrefix,
    SnippetSegment, SpaceName, Tag,
};
use rmcp::model::CallToolResult;

use super::records::files::{attached_to, require_find_files};
use super::{ToolDeps, json_success, reject_if, require_scopes};
use crate::schema::access::sharing::{CircleMemberSummary, CircleSummary};
use crate::schema::records::files::FileDetails;
use crate::schema::search::{
    ConsolePages, ExpiringDocumentSummary, FileHit, KnownUserEntry, OrientInput,
    OrientLimitsOutput, OrientOutput, OrientPluginSummary, PrefixEntry, RecentDocumentSummary,
    SearchFilesInput, SearchFilesOutput, SearchHit, SearchRecordsInput, SearchRecordsOutput,
    TagEntry,
};
use crate::schema::{normalize_member_role, parse_opt_uuid};

fn console_pages(deps: &ToolDeps) -> ConsolePages {
    let page = |tab: &str| format!("{}/?tab={tab}", deps.options.public_base_url);
    ConsolePages {
        trash: page("trash"),
        plugins: deps.plugins.is_some().then(|| page("plugins")),
        // The open requests are above the list of assistants.
        requests: page("agents"),
        assistants: page("agents"),
        account: page("auth"),
    }
}

pub async fn orient(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: OrientInput,
) -> Result<CallToolResult, ServiceError> {
    let scopes = auth.caller.scopes();
    if scopes.has(AuthScope::VaultRead) && !scopes.has(AuthScope::ContextRead) {
        return json_success(&OrientLimitsOutput {
            level: my_level(&deps.access, &auth.caller).await?,
            console_pages: console_pages(deps),
        });
    }
    require_scopes(auth, &[AuthScope::ContextRead])?;
    let space = SpaceName::try_optional(input.space.as_deref())?.map(SpaceName::into_inner);
    let recent_limit = input.recent_limit.unwrap_or(10);
    reject_if(
        recent_limit > 20,
        "`recent_limit` must be between 0 and 20.",
    )?;
    let tag_limit = input.tag_limit.unwrap_or(100);
    reject_if(
        !(1..=200).contains(&tag_limit),
        "`tag_limit` must be between 1 and 200.",
    )?;
    let expiring_days = input.expiring_days.unwrap_or(DEFAULT_EXPIRING_DAYS);
    reject_if(
        !(1..=365).contains(&expiring_days),
        "`expiring_days` must be between 1 and 365.",
    )?;

    let effective_scopes = auth.caller.scopes().to_strings();
    let caller = &auth.caller;

    let known_users = list_known_users(&deps.access)
        .await?
        .into_iter()
        .map(|user| KnownUserEntry {
            member: user.username,
            name: user.display_name,
        })
        .collect();
    let archived_circles =
        list_circles(&deps.access, caller, true, false, MemberOrder::UsernameAsc)
            .await?
            .into_iter()
            .filter(|circle| circle.archived_at.is_some())
            .map(|circle| circle.name)
            .collect();
    let found = orientation(
        &deps.search,
        caller,
        space.as_deref(),
        tag_limit,
        recent_limit,
        expiring_days,
    )
    .await?;
    let username = found.who.username.into_inner();
    let allowed_spaces: Vec<String> = found
        .who
        .allowed_spaces
        .into_iter()
        .map(SpaceName::into_inner)
        .collect();

    let mut members_by_circle = found.members_by_circle;
    let circles: Vec<CircleSummary> = found
        .circles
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
            }
        })
        .collect();

    let tags = found
        .tags
        .into_iter()
        .map(|r| TagEntry {
            space: r.space.into_inner(),
            tag: r.tag,
            document_count: r.document_count,
            file_count: r.file_count,
        })
        .collect();

    let mut prefixes = found.prefixes;
    let prefixes_truncated = prefixes.len() > tag_limit as usize;
    prefixes.truncate(tag_limit as usize);
    let prefixes = prefixes
        .into_iter()
        .map(|r| PrefixEntry {
            space: r.space.into_inner(),
            prefix: r.prefix,
            document_count: r.document_count,
            file_count: r.file_count,
        })
        .collect();

    let recent_documents = found
        .recent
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
        .collect();

    let expiring_soon = found
        .expiring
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

    let mut output = OrientOutput {
        username,
        allowed_spaces,
        circles,
        archived_circles,
        known_users,
        effective_scopes,
        selected_only: found.selected_only,
        level: found.level,
        prefixes,
        prefixes_truncated,
        tags,
        tags_truncated: found.tags_truncated,
        recent_documents,
        expiring_soon,
        expiring_has_more: found.expiring_has_more,
        use_plugins: deps.plugins.is_some().then_some(found.use_plugins),
        plugins: None,
        console_pages: console_pages(deps),
    };

    if output.use_plugins == Some(true) {
        let records = list_user_plugins(&deps.connections, &auth.caller).await?;
        let plugin_ids: Vec<PluginUuid> = records.iter().map(|s| s.id).collect();
        let mut stats_by_plugin = if plugin_ids.is_empty() {
            HashMap::new()
        } else {
            query_plugin_import_stats(&deps.connections, auth, &plugin_ids).await?
        };
        let summaries = records
            .into_iter()
            .map(|src| {
                let imported_count = stats_by_plugin
                    .remove(&src.id)
                    .map_or(0, |st| st.imported_count);
                OrientPluginSummary {
                    id: src.id,
                    kind: src.kind,
                    folders: (src.kind == PluginKind::Imap).then(|| {
                        let parts = src.settings.parts.iter();
                        parts
                            .filter_map(|part| ImapFolder::try_new(part.as_str()).ok())
                            .collect()
                    }),
                    name: src.name.into_inner(),
                    sync_mode: src.settings.sync_mode,
                    enabled: src.enabled,
                    imported_count,
                    last_sync_at: src.last_sync_at,
                    last_success_at: src.last_success_at,
                    last_error: src.last_error,
                }
            })
            .collect();
        output.plugins = Some(summaries);
    }

    json_success(&output)
}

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
) -> Result<CallToolResult, ServiceError> {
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
        return Err(ServiceError::tool(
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
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("`expiring_within_days` must be between 1 and {MAX_EXPIRING_FILTER_DAYS}."),
        ));
    }

    let limit = input.limit.unwrap_or(10);
    if !(1..=30).contains(&limit) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`limit` must be between 1 and 30.",
        ));
    }

    let offset = input.offset.unwrap_or(0);
    // PostgreSQL ranks this many records, and lists more without words.
    let searching = query.is_some();
    let most = if searching {
        SEARCH_CANDIDATES as u32
    } else {
        MAX_BROWSED
    };
    if offset >= most {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("`offset` must be below {most}. Narrow the search instead."),
        ));
    }
    let end = (offset + limit).min(most);

    let include_overdue = input.include_overdue.unwrap_or(true);
    let include_archived = input.include_archived.unwrap_or(false);
    let expiring_within_days = input.expiring_within_days;
    let caller = &auth.caller;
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
        shared_with_person(
            &deps.search,
            caller,
            person.as_ref(),
            i64::from(end - offset) + 1,
            i64::from(offset),
        )
        .await?
    } else if let Some(days) = expiring_within_days
        && query.is_none()
        && !include_archived
        && input.include_overdue != Some(true)
    {
        query_expiring_documents(
            &deps.search,
            caller,
            &ExpiringDocumentsQuery {
                kind: input.kind,
                days,
                include_overdue,
                include_snippet: false,
                space: space.as_deref(),
                prefix: prefix.as_ref(),
                tags: tags.as_deref(),
                origin: None,
                plugin_prefix: None,
                sort: DocumentSortOrder::Expiring,
                limit: i64::from(end - offset) + 1,
                offset: i64::from(offset),
            },
        )
        .await?
    } else {
        Box::pin(query_search_documents(
            &deps.search,
            caller,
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
                plugin_prefix: None,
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

pub async fn search_files(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SearchFilesInput,
) -> Result<CallToolResult, ServiceError> {
    require_find_files(auth)?;
    reject_if(
        input.attached == Some(false) && input.document_id.is_some(),
        "`attached: false` finds files on no document, so omit `document_id`.",
    )?;
    if input.attached.is_some() || input.document_id.is_some() {
        // Without it no document is visible, so every file would look loose and no document would have files.
        require_scopes(auth, &[AuthScope::ContextRead])?;
    }
    let search = FileSearch::new(
        input.query,
        FileFilter {
            kind: input.kind,
            space: SpaceName::try_optional(input.space.as_deref())?.map(SpaceName::into_inner),
            prefix: input.prefix.map(RecordPrefix::try_new).transpose()?,
            document: parse_opt_uuid(input.document_id.as_deref(), "document_id")?,
            attached: input.attached,
            archived: input.archived.unwrap_or(false),
            ..FileFilter::default()
        },
        input.cursor,
        input.limit.unwrap_or(10),
    )
    .map_err(|msg| ServiceError::tool(ErrorCode::InvalidInput, msg.to_string()))?;
    let page = browse_files(&deps.search, &auth.caller, search).await?;
    json_success(&SearchFilesOutput {
        files: page
            .files
            .into_iter()
            .map(|mut hit| FileHit {
                id: hit.file.id,
                attached_to: attached_to(&mut hit.file),
                file: FileDetails::from(hit.file).shortened(),
                page: hit.page,
                excerpt: hit.excerpt,
            })
            .collect(),
        next_cursor: page.next_cursor,
    })
}
