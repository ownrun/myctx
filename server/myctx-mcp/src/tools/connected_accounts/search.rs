use myctx_connector_host::sync::NoPage;
use myctx_connector_host::{EmailFeedHit, EmailFeedOutcome, EmailFeedRequest};
use myctx_database::ServiceError;
use myctx_database::connected_accounts::assistants::MyAccount;
use myctx_types::{
    ConnectedAccountStatusFilter, ConnectorKind, ImapFolder, MAX_QUERY_CHARS, SpaceName,
};

use crate::schema::connected_accounts::{
    ConnectedAccountSearchHit, HitDetails, parse_opt_imap_date_filter, validate_imap_search_term,
};
use crate::schema::search::{
    PlaceToSearch, SearchGroup, SearchHits, SearchInput, SearchPlace, SearchState, SearchedAccount,
    Speed,
};
use crate::tools::connected_accounts::access::why_not;
use crate::tools::connected_accounts::{mail, paperless};

/// The places of `search` that are another system.
pub(crate) const ACCOUNTS: &[SearchPlace] = &[SearchPlace::ConnectedFiles, SearchPlace::Mail];

fn map_feed_hit(mut h: EmailFeedHit) -> ConnectedAccountSearchHit {
    let document = h.document.take();
    ConnectedAccountSearchHit {
        item: h.item.clone(),
        import_status: h.import_status,
        existing_document_id: h.existing_document_id,
        existing_space: h.existing_space.take().map(SpaceName::into_inner),
        date: h.date,
        details: match document {
            Some(document) => HitDetails::Scan(paperless::hit(h.subject, document)),
            None => HitDetails::Mail(mail::hit(h)),
        },
    }
}

/// What `search` looks for in one connected account.
pub(crate) fn account_request(
    account: &MyAccount,
    input: &SearchInput,
    limit: usize,
) -> Result<EmailFeedRequest, ServiceError> {
    let request = EmailFeedRequest {
        connected_account_id: Some(account.id),
        query: validate_imap_search_term(input.query.as_deref(), "query", MAX_QUERY_CHARS)?,
        status: input
            .status
            .and_then(ConnectedAccountStatusFilter::into_status),
        cursor: input.cursor.clone(),
        limit,
        // Who asks for one mailbox wants to see what is new in it.
        refresh: input.account_id.is_some(),
        ..EmailFeedRequest::default()
    };
    if place_of(account.kind) != Some(SearchPlace::Mail) {
        return Ok(request);
    }
    Ok(EmailFeedRequest {
        folder: ImapFolder::try_optional(input.folder.as_deref())?
            .map(|folder| folder.as_part())
            .transpose()?,
        from: validate_imap_search_term(input.from.as_deref(), "from", 254)?,
        since: parse_opt_imap_date_filter(input.since.as_deref(), "since")?,
        before: parse_opt_imap_date_filter(input.before.as_deref(), "before")?,
        ..request
    })
}

impl From<MyAccount> for SearchedAccount {
    fn from(account: MyAccount) -> Self {
        Self {
            account_id: account.id,
            account_name: account.name,
            folder: None,
        }
    }
}

/// Where `search` looks for an account. A password manager has a tool of its own.
pub(crate) fn place_of(kind: ConnectorKind) -> Option<SearchPlace> {
    match kind {
        ConnectorKind::Imap => Some(SearchPlace::Mail),
        ConnectorKind::Paperless => Some(SearchPlace::ConnectedFiles),
        ConnectorKind::Bitwarden => None,
    }
}

/// `waited`: the search asked others first, so this one can have more time alone.
pub(crate) fn account_group(
    account: MyAccount,
    place: SearchPlace,
    found: Result<EmailFeedOutcome, NoPage>,
    waited: bool,
) -> SearchGroup {
    let searched = SearchedAccount::from(account);
    let found = match found {
        Ok(found) => found,
        Err(why) => {
            let (state, error) = match (why, waited) {
                (NoPage::Late, true) => (
                    SearchState::TimedOut,
                    "It did not answer in time. Try it alone with `account_id`.",
                ),
                (NoPage::Late, false) => (
                    SearchState::TimedOut,
                    "It did not answer in time. Try again later.",
                ),
                (NoPage::Gone, _) => (
                    SearchState::Failed,
                    "It was removed or closed for you during the search. See `orient`.",
                ),
            };
            return SearchGroup::without_hits(place, searched, state, error.to_owned());
        }
    };
    let status = found.connected_accounts.into_iter().next();
    let (folder, error) = status.map(|status| (status.folder, status.error)).unzip();
    let searched = SearchedAccount {
        folder: folder.flatten(),
        ..searched
    };
    if let Some(error) = error.flatten() {
        return SearchGroup::without_hits(place, searched, SearchState::Failed, error);
    }
    SearchGroup {
        hits: SearchHits::Items(found.messages.into_iter().map(map_feed_hit).collect()),
        next_cursor: found.next_cursor,
        ..SearchGroup::of(place, Some(searched))
    }
}

pub(crate) fn closed_group(account: MyAccount, place: SearchPlace) -> SearchGroup {
    let why = why_not(account.access).to_owned();
    SearchGroup::without_hits(place, account.into(), SearchState::NotAllowed, why)
}

/// The slow places of these accounts, with the names, so that an assistant can say where something may be.
pub(crate) fn slow_places<'a>(
    accounts: impl Iterator<Item = &'a MyAccount> + Clone,
) -> Vec<PlaceToSearch> {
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

#[cfg(test)]
mod tests {
    use myctx_types::{AccountAccess, ConnectedAccountName, ConnectedAccountUuid};
    use rstest::rstest;
    use serde_json::json;

    use super::*;

    fn mailbox() -> anyhow::Result<MyAccount> {
        Ok(MyAccount {
            id: ConnectedAccountUuid::now_v7(),
            name: ConnectedAccountName::try_new("Gmail")?,
            kind: ConnectorKind::Imap,
            access: AccountAccess::Allow,
        })
    }

    #[test]
    fn only_a_search_in_one_account_does_not_use_the_cache() -> anyhow::Result<()> {
        let account = mailbox()?;
        let mut input = SearchInput::default();
        assert!(!account_request(&account, &input, 10)?.refresh);
        input.account_id = Some(account.id.to_string());
        assert!(account_request(&account, &input, 10)?.refresh);
        Ok(())
    }

    #[rstest]
    #[case::that_waited(NoPage::Late, true, "timed_out", "Try it alone")]
    #[case::with_all_the_time(NoPage::Late, false, "timed_out", "Try again later")]
    #[case::removed(NoPage::Gone, true, "failed", "was removed")]
    fn an_account_without_a_page_says_why(
        #[case] why: NoPage,
        #[case] waited: bool,
        #[case] state: &str,
        #[case] says: &str,
    ) -> anyhow::Result<()> {
        let account = mailbox()?;
        let group = account_group(account.clone(), SearchPlace::Mail, Err(why), waited);
        let mut group = serde_json::to_value(group)?;
        let error = group["error"].take();
        assert!(
            error.as_str().is_some_and(|error| error.contains(says)),
            "{error}"
        );
        assert_eq!(
            group,
            json!({
                "in": "mail", "account_id": account.id, "account_name": "Gmail",
                "state": state, "error": null, "hits": []
            })
        );
        Ok(())
    }
}
