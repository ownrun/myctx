use myctx_connector_host::sync::{MAX_FEED_CONCURRENT_CONNECTED_ACCOUNTS, account_of_cursor};
use myctx_database::connected_accounts::assistants::{MyAccount, my_accounts};
use myctx_database::records::files::FileContents;
use myctx_database::search::documents::DocumentListRow;
use myctx_database::search::lists::{ListQuery, RecordFilter, SharedWith};
use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_search::lists::list_records;
use myctx_types::{
    AccountAccess, ArchivedFilter, AuthScope, ConnectedAccountStatusFilter, ConnectedAccountUuid,
    RecordKind, RecordPrefix, SnippetSegment, SpaceName, Tag,
};
use rmcp::model::CallToolResult;

use crate::schema::parse_opt_uuid;
use crate::schema::records::files::AttachedDocument;
use crate::schema::search::{
    FileHit, SearchGroup, SearchHit, SearchHits, SearchInput, SearchOutput, SearchPlace,
};
use crate::tools::connected_accounts::access::visible_accounts;
use crate::tools::connected_accounts::errors::service_error;
use crate::tools::connected_accounts::search::{
    ACCOUNTS, account_group, account_request, closed_group, place_of, slow_places,
};
use crate::tools::{
    ToolDeps, json_success, reject_if, require_field, require_read, require_scopes,
};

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

pub(crate) async fn search(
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
        let names: Vec<_> = of.iter().map(|place| place.as_str()).collect();
        reject_if(
            !places.iter().any(|place| of.contains(place)),
            format!("`{name}` works only with `in`: {}.", names.join(" or ")),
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
}
