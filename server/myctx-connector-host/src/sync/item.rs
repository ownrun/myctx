//! The texts that stand for an item or a place in a list outside of the server.
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_types::{ConnectedAccountItem, ConnectedAccountItemError, ConnectedAccountUuid};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::ItemRef;

pub(super) fn name_item(
    connected_account: ConnectedAccountUuid,
    item: &ItemRef,
) -> Result<ConnectedAccountItem, ServiceError> {
    Ok(ConnectedAccountItem::try_new(to_text(&(
        connected_account,
        item,
    ))?)?)
}

/// Whoever uses the connected account still has to check that it belongs to the person.
pub(super) fn open_item(
    item: &ConnectedAccountItem,
) -> Result<(ConnectedAccountUuid, ItemRef), ServiceError> {
    Ok(from_text(item.as_str()).ok_or(ConnectedAccountItemError)?)
}

/// The same for the items of one call, which must all be of one connected account.
pub(super) fn open_items_of_one_account(
    items: &[ConnectedAccountItem],
    max: usize,
) -> Result<(ConnectedAccountUuid, Vec<ItemRef>), ServiceError> {
    let invalid = |text| ServiceError::tool(ErrorCode::InvalidInput, text);
    let opened = items.iter().map(open_item).collect::<Result<Vec<_>, _>>()?;
    let id = match opened.first() {
        Some((id, _)) if opened.len() <= max => *id,
        _ => return Err(invalid(format!("`items` takes 1 to {max} items."))),
    };
    if opened.iter().any(|(other, _)| *other != id) {
        return Err(invalid(
            "All `items` must be from one connected account.".to_owned(),
        ));
    }
    Ok((id, opened.into_iter().map(|(_, item)| item).collect()))
}

/// The connected account that an item names. Anybody can write such a text, so this proves nothing.
pub fn account_of_item(item: &ConnectedAccountItem) -> Result<ConnectedAccountUuid, ServiceError> {
    Ok(open_item(item)?.0)
}

pub(super) fn to_text(value: &impl Serialize) -> Result<String, ServiceError> {
    let json = serde_json::to_vec(value).map_err(|err| ServiceError::Internal(err.into()))?;
    Ok(URL_SAFE_NO_PAD.encode(json))
}

/// `None` if this is no such text.
pub(super) fn from_text<T: DeserializeOwned>(text: &str) -> Option<T> {
    let json = URL_SAFE_NO_PAD.decode(text).ok()?;
    serde_json::from_slice(&json).ok()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn an_item_keeps_its_connected_account_and_reference() -> anyhow::Result<()> {
        let connected_account = ConnectedAccountUuid::now_v7();
        let item = ItemRef::of(&json!({ "folder": "Reisen/Süden", "uid": 7 }))?;
        let named = name_item(connected_account, &item)?;
        assert_eq!(open_item(&named)?, (connected_account, item));
        assert_eq!(account_of_item(&named)?, connected_account);
        let cut = ConnectedAccountItem::try_new(&named.as_str()[1..])?;
        assert_eq!(
            open_item(&cut).err().map(|err| err.code()),
            Some(ErrorCode::InvalidInput)
        );
        Ok(())
    }
}
