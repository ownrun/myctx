//! What a caller asks of a list, and the cursor that goes on with it.

use std::collections::HashMap;

use jiff::civil::Date;
use myctx_types::{ConnectedAccountUuid, EmailImportStatus, SyncPart, UserId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::accounts::ConnectedAccountRecord;
use crate::error::ConnectedAccountError;
use crate::sync::cache::{FeedCacheKey, Place};
use crate::sync::feed_types::EmailFeedRequest;
use crate::sync::item::from_text;

const DEFAULT_FEED_LIMIT: usize = 30;
const MAX_FEED_LIMIT: usize = 100;
/// A person has at most 100 connected accounts, and the place in each is shorter than 75 characters.
const MAX_CURSOR_CHARS: usize = 16 * 1024;

pub(super) struct FeedFilterParams {
    pub(super) limit: usize,
    pub(super) folder: Option<SyncPart>,
    pub(super) query: Option<String>,
    pub(super) from: Option<String>,
    pub(super) since: Option<Date>,
    pub(super) before: Option<Date>,
    pub(super) refresh: bool,
    pub(super) cursor: Option<FeedCursor>,
    /// Stands for everything that must stay the same on the next page.
    pub(super) inputs: u64,
}

/// Where a page ended. It comes back from outside, so its places can be anything.
#[derive(Serialize, Deserialize)]
pub(super) struct FeedCursor {
    /// The next page has the same size, because a system can count in pages. It cannot be larger than the request allows.
    pub(super) limit: usize,
    pub(super) inputs: u64,
    pub(super) places: Vec<Place>,
}

impl FeedCursor {
    /// `None` if this is no cursor of a feed. One that is too long is not even read.
    fn read(text: &str) -> Option<Self> {
        (text.len() <= MAX_CURSOR_CHARS)
            .then(|| from_text(text))
            .flatten()
    }
}

impl FeedFilterParams {
    pub(super) fn from_request(req: &EmailFeedRequest) -> Result<Self, ConnectedAccountError> {
        let invalid = |text: &str| ConnectedAccountError::invalid(text);
        let folder = req.folder.clone();
        let query = trim_non_empty(req.query.as_deref());
        let from = trim_non_empty(req.from.as_deref());
        if let (Some(s), Some(b)) = (req.since, req.before)
            && s >= b
        {
            return Err(invalid("`since` must be earlier than `before`."));
        }
        let inputs = serde_json::to_vec(&(
            req.connected_account_id,
            req.kind,
            &folder,
            &query,
            &from,
            req.since,
            req.before,
            req.status.map(EmailImportStatus::as_str),
        ))
        .map_err(|err| ConnectedAccountError::Internal(err.into()))?;
        let inputs = Sha256::digest(inputs)
            .iter()
            .take(8)
            .fold(0, |sum, byte| (sum << 8) | u64::from(*byte));
        let limit = match req.limit {
            0 => DEFAULT_FEED_LIMIT,
            limit => limit.min(MAX_FEED_LIMIT),
        };
        let cursor = req
            .cursor
            .as_deref()
            .map(|text| {
                FeedCursor::read(text)
                    .filter(|cursor| cursor.inputs == inputs && (1..=limit).contains(&cursor.limit))
                    .ok_or_else(|| {
                        invalid("`cursor` works only with the same inputs as the page before.")
                    })
            })
            .transpose()?;
        let limit = cursor.as_ref().map_or(limit, |cursor| cursor.limit);
        Ok(Self {
            limit,
            folder,
            query,
            from,
            since: req.since,
            before: req.before,
            refresh: req.refresh,
            cursor,
            inputs,
        })
    }

    /// Which connected accounts a page shows, where it starts in each, and which ones wait for a later page.
    pub(super) fn places(
        &self,
        connected_accounts: Vec<ConnectedAccountRecord>,
    ) -> (Vec<(ConnectedAccountRecord, Option<Value>)>, Vec<Place>) {
        let mut places: Vec<(ConnectedAccountRecord, Option<Value>)> = match &self.cursor {
            None => connected_accounts
                .into_iter()
                .map(|connected_account| (connected_account, None))
                .collect(),
            Some(cursor) => {
                let mut connected_accounts: HashMap<ConnectedAccountUuid, ConnectedAccountRecord> =
                    connected_accounts
                        .into_iter()
                        .map(|connected_account| (connected_account.id, connected_account))
                        .collect();
                cursor
                    .places
                    .iter()
                    .filter_map(|(id, place)| Some((connected_accounts.remove(id)?, place.clone())))
                    .collect()
            }
        };
        let waiting = places.split_off(places.len().min(self.limit));
        let waiting = waiting
            .into_iter()
            .map(|(connected_account, place)| (connected_account.id, place));
        (places, waiting.collect())
    }

    pub(super) fn cache_key(
        &self,
        owner_user_id: UserId,
        req: &EmailFeedRequest,
        connected_accounts: &[ConnectedAccountRecord],
    ) -> FeedCacheKey {
        let revisions = connected_accounts
            .iter()
            .map(|src| (src.id, src.updated_at))
            .collect();
        FeedCacheKey {
            revisions,
            owner_user_id,
            connected_account_id: req.connected_account_id,
            kind: req.kind,
            folder: self.folder.clone(),
            query: self.query.clone(),
            from: self.from.clone(),
            since: self.since,
            before: self.before,
            cursor: req.cursor.clone(),
            limit: self.limit,
        }
    }
}

/// The first connected account that a cursor goes on with. Anybody can write one, so this proves nothing.
pub fn account_of_cursor(cursor: &str) -> Option<ConnectedAccountUuid> {
    FeedCursor::read(cursor)?.places.first().map(|(id, _)| *id)
}

fn trim_non_empty(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The part of a connected account that a list shows. A connected account without parts has none.
pub(super) fn listed_folder(requested: Option<&SyncPart>, parts: &[SyncPart]) -> Option<SyncPart> {
    requested.or(Some(parts.first()?)).cloned()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anyhow::Result;
    use jiff::Timestamp;
    use myctx_connector_api::Settings;
    use myctx_sealing::SealedValue;
    use myctx_types::{ConnectedAccountEndpoint, ConnectedAccountName, ConnectorKind, SyncMode};
    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::sync::item::to_text;

    fn connected_account(id: u128) -> Result<ConnectedAccountRecord> {
        Ok(ConnectedAccountRecord {
            id: ConnectedAccountUuid::from_non_nil(Uuid::from_u128(id))?,
            owner_user_id: UserId::from_non_nil(Uuid::from_u128(1))?,
            name: ConnectedAccountName::try_new("Mail")?,
            kind: ConnectorKind::Imap,
            settings: Settings {
                saved: json!({}),
                endpoint: ConnectedAccountEndpoint::of(ConnectorKind::Imap, "imap.example.com"),
                sync_mode: SyncMode::Manual,
                sync_every: Duration::ZERO,
                parts: Vec::new(),
                saves_files: false,
                noted: serde_json::Map::new(),
            },
            login: SealedValue::try_new([&[2][..], &[0; 48]].concat())?.into(),
            enabled: true,
            assistant_access: myctx_types::AccountAccess::Allow,
            changes_explained: true,
            last_sync_at: None,
            last_success_at: None,
            next_sync_at: None,
            last_sync_count: 0,
            consecutive_errors: 0,
            last_error: None,
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
        })
    }

    #[test]
    fn a_page_goes_on_where_each_connected_account_ended() -> Result<()> {
        let mut request = EmailFeedRequest {
            connected_account_id: None,
            kind: None,
            folder: None,
            query: None,
            from: None,
            since: None,
            before: None,
            status: None,
            cursor: None,
            limit: 2,
            refresh: false,
        };
        let numbers = |request: &EmailFeedRequest, connected_accounts: &[u128]| -> Result<_> {
            let connected_accounts: Result<Vec<_>> = connected_accounts
                .iter()
                .map(|id| connected_account(*id))
                .collect();
            let filters = FeedFilterParams::from_request(request)?;
            let (shown, waiting) = filters.places(connected_accounts?);
            let shown: Vec<_> = shown
                .into_iter()
                .map(|(connected_account, place)| (connected_account.id.as_uuid().as_u128(), place))
                .collect();
            let waiting: Vec<_> = waiting
                .into_iter()
                .map(|(id, place)| (id.as_uuid().as_u128(), place))
                .collect();
            Ok((filters.inputs, shown, waiting))
        };
        // More connected accounts than the page has rows, so the last one waits.
        let (inputs, shown, waiting) = numbers(&request, &[11, 12, 13])?;
        assert_eq!(shown, [(11, None), (12, None)]);
        assert_eq!(waiting, [(13, None)]);

        // Number 11 came to its end. Number 12 was removed meanwhile, and 14 was added.
        let place = |id| anyhow::Ok(ConnectedAccountUuid::from_non_nil(Uuid::from_u128(id))?);
        let places = vec![
            (place(13)?, None),
            (place(12)?, Some(json!(5))),
            (place(15)?, Some(json!(7))),
        ];
        request.cursor = Some(to_text(&FeedCursor {
            limit: 2,
            inputs,
            places,
        })?);
        let (_, shown, waiting) = numbers(&request, &[11, 13, 14, 15])?;
        assert_eq!(shown, [(13, None), (15, Some(json!(7)))]);
        assert_eq!(waiting, []);

        // A cursor of another search does not fit. The pages keep their size.
        let other = EmailFeedRequest {
            query: Some("lease".into()),
            ..request.clone()
        };
        assert!(FeedFilterParams::from_request(&other).is_err());
        let larger = EmailFeedRequest {
            limit: 3,
            ..request.clone()
        };
        assert_eq!(FeedFilterParams::from_request(&larger)?.limit, 2);
        [(0, false), (1, true), (3, true), (4, false)]
            .into_iter()
            .try_for_each(|(limit, fits)| -> Result<()> {
                let places = vec![(place(13)?, None)];
                let cursor = to_text(&FeedCursor {
                    limit,
                    inputs,
                    places,
                })?;
                let request = EmailFeedRequest {
                    cursor: Some(cursor),
                    ..larger.clone()
                };
                assert_eq!(FeedFilterParams::from_request(&request).is_ok(), fits);
                Ok(())
            })?;
        assert_eq!(
            account_of_cursor(request.cursor.as_deref().unwrap_or_default()),
            Some(place(13)?)
        );
        assert_eq!(account_of_cursor("7,n10"), None);

        // The longest one fits, and a longer one is not even read.
        let place = json!({ "uidvalidity": u32::MAX, "before_uid": u32::MAX });
        let places = |count: u128| -> Result<String> {
            let ids = (1..=count).map(|id| ConnectedAccountUuid::from_non_nil(Uuid::from_u128(id)));
            let places = ids
                .map(|id| Ok((id?, Some(place.clone()))))
                .collect::<Result<_>>()?;
            Ok(to_text(&FeedCursor {
                limit: 2,
                inputs,
                places,
            })?)
        };
        [(100, true), (200, false)]
            .into_iter()
            .try_for_each(|(count, fits)| -> Result<()> {
                request.cursor = Some(places(count)?);
                let filters = FeedFilterParams::from_request(&request).ok();
                let limit = filters.map(|filters| filters.limit);
                assert_eq!(limit, fits.then_some(2));
                let account = account_of_cursor(request.cursor.as_deref().unwrap_or_default());
                assert_eq!(account.is_some(), fits);
                Ok(())
            })
    }

    #[test]
    fn a_list_shows_the_wanted_folder_or_the_first_one() -> Result<()> {
        // The requested folder, else the first one of the connected account. A connected account without folders has none.
        let all_mail = SyncPart::try_new("[Gmail]/All Mail")?;
        let receipts = SyncPart::try_new("Receipts")?;
        let configured = [all_mail.clone(), SyncPart::try_new("INBOX")?];
        assert_eq!(listed_folder(None, &configured), Some(all_mail));
        assert_eq!(
            listed_folder(Some(&receipts), &configured),
            Some(receipts.clone())
        );
        assert_eq!(listed_folder(Some(&receipts), &[]), None);
        Ok(())
    }
}
