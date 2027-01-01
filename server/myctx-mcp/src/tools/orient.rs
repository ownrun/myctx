use std::collections::{HashMap, HashSet};

use myctx_connector_host::accounts::list_user_connected_accounts;
use myctx_connector_host::query_connected_account_import_stats;
use myctx_database::access::circles::{KnownUser, list_circles, list_known_users};
use myctx_database::access::{MemberOrder, my_level};
use myctx_database::connected_accounts::assistants::MyAccount;
use myctx_database::search::orientation::orientation;
use myctx_database::{AuthUser, ServiceError};
use myctx_types::{AccountAccess, AuthScope, ConnectedAccountUuid, SpaceName};
use rmcp::model::CallToolResult;

use crate::schema::access::sharing::{CircleMemberSummary, CircleSummary};
use crate::schema::search::{
    ConsolePages, ExpiringDocumentSummary, KnownUserEntry, OrientAccountDetails,
    OrientConnectedAccountSummary, OrientInput, OrientLimitsOutput, OrientOutput, PlaceToSearch,
    PrefixEntry, RecentRecordSummary, SearchPlace, Speed, TagEntry,
};
use crate::tools::connected_accounts::errors::service_error;
use crate::tools::connected_accounts::search::slow_places;
use crate::tools::{ToolDeps, assistants_url, json_success, require_scopes};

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
        requests: assistants_url(deps),
        assistants: assistants_url(deps),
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

pub(crate) async fn orient(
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

#[cfg(test)]
mod tests {
    use myctx_types::Username;

    use super::*;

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
