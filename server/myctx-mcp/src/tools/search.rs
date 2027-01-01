use std::collections::{HashMap, HashSet};

use myctx_connector_host::accounts::list_user_connected_accounts;
use myctx_connector_host::query_connected_account_import_stats;
use myctx_connector_host::sync::{MAX_FEED_CONCURRENT_CONNECTED_ACCOUNTS, account_of_cursor};
use myctx_database::access::circles::{KnownUser, list_circles, list_known_users};
use myctx_database::access::{MemberOrder, my_level};
use myctx_database::connected_accounts::assistants::{MyAccount, my_accounts};
use myctx_database::records::files::FileContents;
use myctx_database::search::documents::DocumentListRow;
use myctx_database::search::lists::{ListQuery, RecordFilter, SharedWith};
use myctx_database::search::orientation::orientation;
use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_search::lists::list_records;
use myctx_types::{
    AccountAccess, ArchivedFilter, AuthScope, ConnectedAccountStatusFilter, ConnectedAccountUuid,
    RecordKind, RecordPrefix, SnippetSegment, SpaceName, Tag,
};
use rmcp::model::CallToolResult;

use crate::schema::access::sharing::{CircleMemberSummary, CircleSummary};
use crate::schema::parse_opt_uuid;
use crate::schema::records::files::AttachedDocument;
use crate::schema::search::{
    ConsolePages, ExpiringDocumentSummary, FileHit, KnownUserEntry, OrientAccountDetails,
    OrientConnectedAccountSummary, OrientInput, OrientLimitsOutput, OrientOutput, PlaceToSearch,
    PrefixEntry, RecentRecordSummary, SearchGroup, SearchHit, SearchHits, SearchInput,
    SearchOutput, SearchPlace, Speed, TagEntry,
};
use crate::tools::connected_accounts::{
    account_group, account_request, closed_group, place_of, service_error, visible_accounts,
};
use crate::tools::{
    ToolDeps, json_success, reject_if, require_field, require_read, require_scopes,
};

/// Tags and prefixes in `orient`.
const TAG_LIMIT: u32 = 100;

fn console_pages(deps: &ToolDeps) -> ConsolePages {
    let page = |tab: &str| format!("{}/?tab={tab}", deps.options.public_base_url);
    ConsolePages {
        trash: page("trash"),
        connected_accounts: deps
            .connected_accounts
            .is_some()
            .then(|| page("connected-accounts")),
        // The open requests are above the list of assistants.
        requests: page("agents"),
        assistants: page("agents"),
        actions: page("actions"),
        account: page("auth"),
    }
}

/// The people to share with, first those from the circles of the person, and whether there are more.
fn first_people(
    mut people: Vec<KnownUser>,
    in_circles: &HashSet<&str>,
) -> (Vec<KnownUserEntry>, bool) {
    people.sort_by_key(|user| !in_circles.contains(user.username.as_str()));
    let truncated = people.len() > TAG_LIMIT as usize;
    let people = people.into_iter().take(TAG_LIMIT as usize);
    let people = people.map(|user| KnownUserEntry {
        member: user.username,
        name: user.display_name,
    });
    (people.collect(), truncated)
}

pub async fn orient(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: OrientInput,
) -> Result<CallToolResult, ServiceError> {
    let scopes = auth.caller.scopes();
    if scopes.has(AuthScope::VaultRead) && !scopes.has(AuthScope::ContextRead) {
        return json_success(&OrientLimitsOutput {
            level: my_level(&deps.database, &auth.caller).await?,
            console_pages: console_pages(deps),
        });
    }
    require_scopes(auth, &[AuthScope::ContextRead])?;
    let space = SpaceName::try_optional(input.space.as_deref())?.map(SpaceName::into_inner);

    let effective_scopes = auth.caller.scopes().to_strings();
    let caller = &auth.caller;

    let archived_circles = list_circles(&deps.database, caller, true, MemberOrder::UsernameAsc)
        .await?
        .into_iter()
        .filter(|circle| circle.archived_at.is_some())
        .map(|circle| circle.name)
        .collect();
    let found = orientation(&deps.database, caller, space.as_deref(), TAG_LIMIT).await?;
    let username = found.who.username.into_inner();
    let allowed_spaces: Vec<String> = found
        .who
        .allowed_spaces
        .into_iter()
        .map(SpaceName::into_inner)
        .collect();

    let mut members_by_circle = found.members_by_circle;
    let in_circles = members_by_circle
        .values()
        .flatten()
        .map(|member| member.member.as_str())
        .collect();
    let known_users = list_known_users(&deps.database, caller).await?;
    let (known_users, people_truncated) = first_people(known_users, &in_circles);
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
                joint_ownership: r.auto_co_own,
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
    let prefixes_truncated = prefixes.len() > TAG_LIMIT as usize;
    prefixes.truncate(TAG_LIMIT as usize);
    let prefixes = prefixes
        .into_iter()
        .map(|r| PrefixEntry {
            space: r.space.into_inner(),
            prefix: r.prefix,
            document_count: r.document_count,
            file_count: r.file_count,
        })
        .collect();

    let recent_records = found
        .recent
        .into_iter()
        .map(|r| RecentRecordSummary {
            id: r.id,
            kind: r.kind,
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
        people_truncated,
        effective_scopes,
        selected_only: found.selected_only,
        level: found.level,
        prefixes,
        prefixes_truncated,
        tags,
        tags_truncated: found.tags_truncated,
        recent_records,
        expiring_soon,
        expiring_has_more: found.expiring_has_more,
        search_in: vec![PlaceToSearch {
            place: SearchPlace::Myctx,
            speed: Speed::Fast,
            accounts: Vec::new(),
        }],
        connected_accounts: None,
        console_pages: console_pages(deps),
    };

    if deps.connected_accounts.is_some() && !found.accounts.is_empty() {
        output.search_in.extend(slow_places(found.accounts.iter()));
        output.connected_accounts = Some(account_summaries(deps, auth, found.accounts).await?);
    }

    json_success(&output)
}

/// All accounts of the person, with details of those that the assistant may use.
async fn account_summaries(
    deps: &ToolDeps,
    auth: &AuthUser,
    accounts: Vec<MyAccount>,
) -> Result<Vec<OrientConnectedAccountSummary>, ServiceError> {
    let records = list_user_connected_accounts(&deps.connections, &auth.caller)
        .await
        .map_err(service_error)?;
    // Nobody can import from a password manager.
    let account_ids: Vec<ConnectedAccountUuid> = records
        .iter()
        .filter(|connected_account| deps.connections.has_items(connected_account.kind))
        .map(|connected_account| connected_account.id)
        .collect();
    let stats = if account_ids.is_empty() {
        HashMap::new()
    } else {
        query_connected_account_import_stats(&deps.connections, auth, &account_ids).await?
    };
    let mut details: HashMap<_, _> = records
        .into_iter()
        .map(|src| {
            let details = OrientAccountDetails {
                folders: deps
                    .connections
                    .can_filter(src.kind)
                    .then_some(src.settings.parts),
                sync_mode: src.settings.sync_mode,
                enabled: src.enabled,
                imported_count: stats.get(&src.id).map_or(0, |st| st.imported_count),
                last_sync_at: src.last_sync_at,
                last_success_at: src.last_success_at,
                last_error: src.last_error,
            };
            (src.id, details)
        })
        .collect();
    Ok(accounts
        .into_iter()
        .map(|account| OrientConnectedAccountSummary {
            // The setting can change between the two queries.
            details: details
                .remove(&account.id)
                .filter(|_| account.access == AccountAccess::Allow),
            id: account.id,
            kind: account.kind,
            name: account.name,
            access: account.access,
        })
        .collect())
}

/// Assistants read Markdown, so a match is bold.
fn mark_match(segment: &SnippetSegment) -> String {
    if segment.highlight {
        format!("**{}**", segment.text)
    } else {
        segment.text.clone()
    }
}

const MYCTX: &[SearchPlace] = &[SearchPlace::Myctx];
const MAIL: &[SearchPlace] = &[SearchPlace::Mail];
const ACCOUNTS: &[SearchPlace] = &[SearchPlace::ConnectedFiles, SearchPlace::Mail];
const WRONG_CURSOR: &str = "`cursor` works only with the same inputs as the page before.";
/// In one answer. A person can have many accounts, and each gives at least one.
const MAX_HITS: usize = 60;

/// The filters of a search that somebody uses, and the places that have them. Some assistants send each input, so a blank
/// one or the default does not count. A blank `shared_with` or `document_id` does: it is refused, and must not give all
/// records.
fn used_filters(input: &SearchInput) -> Vec<(&'static str, &'static [SearchPlace])> {
    let has_text =
        |text: &Option<String>| text.as_ref().is_some_and(|text| !text.trim().is_empty());
    let status = input
        .status
        .and_then(ConnectedAccountStatusFilter::into_status);
    [
        ("from", has_text(&input.from), MAIL),
        ("since", has_text(&input.since), MAIL),
        ("before", has_text(&input.before), MAIL),
        ("folder", has_text(&input.folder), MAIL),
        ("status", status.is_some(), ACCOUNTS),
        ("kind", input.kind.is_some(), MYCTX),
        ("space", has_text(&input.space), MYCTX),
        ("prefix", has_text(&input.prefix), MYCTX),
        (
            "tags",
            input
                .tags
                .iter()
                .flatten()
                .any(|tag| !tag.trim().is_empty()),
            MYCTX,
        ),
        (
            "archived",
            input.archived.unwrap_or_default() != ArchivedFilter::default(),
            MYCTX,
        ),
        (
            "expiring_within_days",
            input.expiring_within_days.is_some(),
            MYCTX,
        ),
        ("file_type", input.file_type.is_some(), MYCTX),
        ("document_id", input.document_id.is_some(), MYCTX),
        ("attached", input.attached.is_some(), MYCTX),
        ("shared_with", input.shared_with.is_some(), MYCTX),
    ]
    .into_iter()
    .filter(|(_, used, _)| *used)
    .map(|(name, _, places)| (name, places))
    .collect()
}

/// The slow places of these accounts, with the names, so that an assistant can say where something may be.
fn slow_places<'a>(accounts: impl Iterator<Item = &'a MyAccount> + Clone) -> Vec<PlaceToSearch> {
    ACCOUNTS
        .iter()
        .map(|place| PlaceToSearch {
            place: *place,
            speed: Speed::Slow,
            accounts: accounts
                .clone()
                .filter(|account| place_of(account.kind) == Some(*place))
                .map(|account| account.name.clone())
                .collect(),
        })
        .filter(|slow| !slow.accounts.is_empty())
        .collect()
}

/// The accounts for a search that needs none. PostgreSQL gives none to an assistant that may not see them.
async fn accounts_to_mention(
    deps: &ToolDeps,
    auth: &AuthUser,
) -> Result<Vec<MyAccount>, ServiceError> {
    if deps.connected_accounts.is_none() {
        return Ok(Vec::new());
    }
    Ok(my_accounts(&deps.database, &auth.caller)
        .await?
        .unwrap_or_default())
}

/// How many hits each account gives.
fn hits_for_each(limit: usize, in_myctx: bool, accounts: usize) -> usize {
    let left = MAX_HITS - if in_myctx { limit } else { 0 };
    limit.min((left / accounts.max(1)).max(1))
}

pub async fn search(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SearchInput,
) -> Result<CallToolResult, ServiceError> {
    let limit = input.limit.unwrap_or(10) as usize;
    reject_if(
        !(1..=30).contains(&limit),
        format!("`limit` must be between 1 and 30, not {limit}."),
    )?;
    let named = input.places.clone().filter(|places| !places.is_empty());
    let account_id: Option<ConnectedAccountUuid> =
        parse_opt_uuid(input.account_id.as_deref(), "account_id")?;
    let slow = |places: &Vec<_>| places.iter().any(|place| ACCOUNTS.contains(place));
    let accounts = if account_id.is_some() || named.as_ref().is_some_and(slow) {
        visible_accounts(deps, auth, &[AuthScope::ContextRead]).await?
    } else {
        require_search(auth, &input)?;
        accounts_to_mention(deps, auth).await?
    };
    let places = match account_id {
        None => named.unwrap_or_else(|| MYCTX.to_vec()),
        Some(id) => {
            let account = accounts.iter().find(|account| account.id == id);
            let account = account.ok_or_else(|| {
                ServiceError::tool(ErrorCode::NotFound, "Connected account not found.")
            })?;
            let place = require_field(
                place_of(account.kind),
                "This is a password manager. Use `search_passwords`.",
            )?;
            reject_if(
                named.is_some_and(|named| named.iter().any(|other| *other != place)),
                "`account_id` searches only this account. Leave out `in`, or `account_id` to search more.",
            )?;
            vec![place]
        }
    };
    let filters = used_filters(&input);
    filters.iter().try_for_each(|(name, of)| {
        let of: Vec<_> = of.iter().map(|place| place.as_str()).collect();
        reject_if(
            !places.iter().any(|place| of.contains(&place.as_str())),
            format!("`{name}` works only with `in`: {}.", of.join(" or ")),
        )
    })?;
    // `myctx` refuses the filters that do not go with it, but the other places do not know it.
    reject_if(
        input.shared_with.is_some() && places.iter().any(|place| *place != SearchPlace::Myctx),
        "`shared_with` works only in `myctx`. Search the other places in a call of their own, without it.",
    )?;

    let wanted = |account: &MyAccount| match account_id {
        Some(id) => account.id == id,
        None => place_of(account.kind).is_some_and(|place| places.contains(&place)),
    };
    let not_searched = slow_places(accounts.iter().filter(|account| !wanted(account)));
    let has = |place| {
        accounts
            .iter()
            .any(|account| place_of(account.kind) == Some(place))
    };
    let not_connected = ACCOUNTS
        .iter()
        .copied()
        .filter(|place| places.contains(place) && !has(*place))
        .collect();

    // A cursor goes on with the one place that it comes from.
    let goes_on = input.cursor.as_deref().map(account_of_cursor);
    let in_myctx = places.contains(&SearchPlace::Myctx) && matches!(goes_on, None | Some(None));
    let (open, closed): (Vec<_>, Vec<_>) = accounts
        .iter()
        .filter(|account| wanted(account))
        .filter(|account| goes_on.is_none_or(|of| of == Some(account.id)))
        .filter_map(|account| Some((account.clone(), place_of(account.kind)?)))
        .partition(|(account, _)| account.access == AccountAccess::Allow);
    reject_if(
        goes_on.is_some() && !in_myctx && open.is_empty() && closed.is_empty(),
        WRONG_CURSOR,
    )?;

    let for_each = hits_for_each(limit, in_myctx, open.len());
    let requests = open
        .iter()
        .map(|(account, _)| account_request(account, &input, for_each))
        .collect::<Result<Vec<_>, _>>()?;
    let (in_myctx, found) = tokio::try_join!(
        async {
            match in_myctx {
                true => search_myctx(deps, auth, input, limit).await.map(Some),
                false => Ok(None),
            }
        },
        async {
            match &deps.connected_accounts {
                Some(enabled) => {
                    let time = deps.options.slow_search_time;
                    enabled
                        .sync
                        .search_each(auth, requests, time)
                        .await
                        .map_err(service_error)
                }
                None => Ok(Vec::new()),
            }
        },
    )?;
    let open = open.into_iter().zip(found).enumerate();
    let mut groups: Vec<SearchGroup> = in_myctx
        .into_iter()
        .chain(open.map(|(index, ((account, place), found))| {
            let waited = index >= MAX_FEED_CONCURRENT_CONNECTED_ACCOUNTS;
            account_group(account, place, found, waited)
        }))
        .chain(
            closed
                .into_iter()
                .map(|(account, place)| closed_group(account, place)),
        )
        .collect();
    groups.iter_mut().for_each(|group| {
        let others = filters.iter().filter(|(_, of)| !of.contains(&group.place));
        group.ignored = others.map(|(name, _)| *name).collect();
    });
    json_success(&SearchOutput {
        groups,
        not_searched,
        not_connected,
    })
}

/// Without `context:read` no document is visible, so these would answer as if there were none.
fn require_search(auth: &AuthUser, input: &SearchInput) -> Result<(), ServiceError> {
    require_read(auth)?;
    if input.kind == Some(RecordKind::Document)
        || input.document_id.is_some()
        || input.attached.is_some()
        || input.shared_with.is_some()
    {
        require_scopes(auth, &[AuthScope::ContextRead])?;
    }
    Ok(())
}

async fn search_myctx(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SearchInput,
    limit: usize,
) -> Result<SearchGroup, ServiceError> {
    let tags = input
        .tags
        .as_deref()
        .map(Tag::normalize_document_tags)
        .transpose()?
        .filter(|tags| !tags.is_empty());
    let query = ListQuery {
        query: input.query,
        filter: RecordFilter {
            kind: input.kind,
            space: SpaceName::try_optional(input.space.as_deref())?.map(SpaceName::into_inner),
            prefix: input.prefix.map(RecordPrefix::try_new).transpose()?,
            tags,
            archived: input.archived,
            expiring_within_days: input.expiring_within_days,
            file_type: input.file_type,
            document_id: parse_opt_uuid(input.document_id.as_deref(), "document_id")?,
            attached: input.attached,
            // A blank name must not give all records.
            shared_with: input
                .shared_with
                .map(SpaceName::try_new)
                .transpose()?
                .map(|name| SharedWith::new(name, &auth.db_role)),
            ..RecordFilter::default()
        },
        sort: None,
        cursor: input.cursor,
        limit,
    };
    let page = Box::pin(list_records(&deps.search, &auth.caller, query)).await?;
    Ok(SearchGroup {
        hits: SearchHits::Records(page.rows.into_iter().map(search_hit).collect()),
        next_cursor: page.next_cursor,
        narrow_search: page.narrow_search,
        needs_approval_left_out: page.needs_approval_left_out,
        ..SearchGroup::of(SearchPlace::Myctx, None)
    })
}

fn search_hit(r: DocumentListRow) -> SearchHit {
    let file = r.file.map(|file| FileHit {
        attached_to: file
            .attached_to
            .into_iter()
            .map(|document| AttachedDocument {
                id: document.id,
                title: document.title,
                archived_at: document.archived_at,
            })
            .collect(),
        size_bytes: file.contents.as_ref().and_then(FileContents::size_bytes),
        mime_type: file.contents.map(|contents| contents.mime_type),
    });
    SearchHit {
        id: r.id,
        kind: r.kind,
        space: r.space.into_inner(),
        prefix: r.prefix,
        title: r.title,
        snippet: r
            .snippet
            .map(|segments| segments.iter().map(mark_match).collect()),
        tags: r.tags,
        external_key: r.external_key,
        starts_on: r.starts_on,
        ends_on: r.ends_on,
        days_left: r.days_left,
        revision: r.revision,
        sensitive: r.sensitive,
        needs_approval: !r.can_read,
        updated_at: r.updated_at,
        archived_at: r.archived_at,
        updated_by: r.updated_by,
        file,
        score: r.score,
        match_type: r.match_type,
        page: r.page,
        excerpt: r.excerpt,
        my_access: r.my_access,
    }
}

#[cfg(test)]
mod tests {
    use myctx_types::Username;
    use rstest::rstest;
    use serde_json::json;

    use super::*;

    #[rstest]
    #[case::one_account(10, true, 1, 10)]
    #[case::many_accounts(10, true, 10, 5)]
    #[case::without_myctx(10, false, 6, 10)]
    #[case::at_least_one(30, true, 100, 1)]
    #[case::no_account(30, true, 0, 30)]
    fn an_answer_has_a_limit_over_all_accounts(
        #[case] limit: usize,
        #[case] in_myctx: bool,
        #[case] accounts: usize,
        #[case] expected: usize,
    ) {
        assert_eq!(hits_for_each(limit, in_myctx, accounts), expected);
    }

    #[rstest]
    #[case::blank(json!({ "from": "", "since": " ", "before": "", "folder": "", "space": " ", "prefix": "", "tags": [] }), &[])]
    #[case::blank_tag(json!({ "tags": [" "] }), &[])]
    #[case::defaults(json!({ "status": "all", "archived": "exclude" }), &[])]
    #[case::used(json!({ "from": "shop", "status": "new", "tags": ["tax"], "archived": "only" }), &["from", "status", "tags", "archived"])]
    #[case::refused_later(json!({ "shared_with": "" }), &["shared_with"])]
    fn a_blank_filter_does_not_count(
        #[case] input: serde_json::Value,
        #[case] expected: &[&str],
    ) -> anyhow::Result<()> {
        let used = used_filters(&serde_json::from_value(input)?);
        let used: Vec<_> = used.into_iter().map(|(name, _)| name).collect();
        assert_eq!(used, expected);
        Ok(())
    }

    #[test]
    fn people_from_the_circles_come_first() -> anyhow::Result<()> {
        let person = |n: u32| {
            anyhow::Ok(KnownUser {
                username: Username::try_new(format!("p{n:03}"))?,
                display_name: String::new(),
            })
        };
        let people = |count| (1..=count).map(person).collect::<Result<Vec<_>, _>>();
        let in_circles = HashSet::from(["p101", "p007"]);
        let (first, truncated) = first_people(people(TAG_LIMIT + 1)?, &in_circles);
        let names: Vec<_> = first.iter().map(|user| user.member.as_str()).collect();
        assert_eq!(names[..4], ["p007", "p101", "p001", "p002"]);
        assert_eq!((names.len(), truncated), (TAG_LIMIT as usize, true));
        assert!(!first_people(people(TAG_LIMIT)?, &in_circles).1);
        Ok(())
    }
}
