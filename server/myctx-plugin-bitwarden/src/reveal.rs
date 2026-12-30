//! Reads one secret after the person approved it.

use jiff::Timestamp;
use myctx_net_guard::Host;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::client::{Login, MAX_ANSWER_BYTES, MAX_TEXT, Session};
use crate::error::Error;
use crate::items::{Keys, RawItem, RawProfile};
use crate::sign_in::{ApprovedKey, SignIn, run_blocking};
use crate::totp::{OneTimeCode, code_at};

/// The one secret that the person is asked for.
#[derive(Clone, Serialize, Deserialize)]
pub struct Target {
    pub item: Uuid,
    /// The key of the secret in the list of items.
    pub secret: String,
    /// The revision in the list of items. If the item changed since, nothing is shown: `custom.1` could be another
    /// field now, and the person saw the old name.
    pub revision: String,
}

/// What the person approved. It has no `Debug` and is wiped.
pub enum Secret {
    Text(Zeroizing<String>),
    Code(OneTimeCode),
}

impl Target {
    /// Gets the item and refuses it if the secret cannot be shown.
    pub(crate) async fn fetch(&self, session: &Session) -> Result<RawItem, Error> {
        let path = format!("/api/ciphers/{}", self.item);
        let item: RawItem = match session.get(&path, MAX_ANSWER_BYTES).await {
            // Vaultwarden says 400 for an item that is not there.
            Err(Error::Status(400 | 404)) => return Err(Error::ItemGone),
            answer => answer?,
        };
        // The revision is saved in the `SignIn`, which has room for this much.
        if item.id != self.item || item.revision_date.len() > MAX_TEXT {
            return Err(Error::UnexpectedAnswer);
        }
        if item.deleted_date.is_some() {
            return Err(Error::ItemGone);
        }
        if item.revision_date != self.revision {
            return Err(Error::ItemChanged);
        }
        if item.asks_again() {
            return Err(Error::Reprompt);
        }
        if !item
            .secrets()
            .iter()
            .any(|secret| secret.key == self.secret)
        {
            return Err(Error::NoSuchSecret);
        }
        Ok(item)
    }
}

/// Reads the secret that the approval was started for. A one-time code is made here, so its secret stays inside.
pub async fn reveal(
    login: &Login,
    sign_in: SignIn,
    key: ApprovedKey,
    allowed_private_hosts: &[Host],
) -> Result<Secret, Error> {
    let target = sign_in.target().cloned().ok_or(Error::OtherApproval)?;
    let session = sign_in.open_session(login, allowed_private_hosts).await?;
    let item = target.fetch(&session).await?;
    let profile: RawProfile = session
        .get("/api/accounts/profile", MAX_ANSWER_BYTES)
        .await?;
    run_blocking(move || {
        // Only the first one, because a server could repeat it many times.
        let organization = profile
            .organizations()
            .find(|organization| Some(organization.id) == item.organization_id);
        let keys = Keys::open(sign_in.open_key(&key)?, &profile, organization)?;
        let secrets = item.secrets();
        let secret = secrets
            .iter()
            .find(|secret| secret.key == target.secret)
            .ok_or(Error::NoSuchSecret)?;
        let text = keys.of_item(&item)?.open_text(secret.value)?;
        if secret.key == "totp" {
            return Ok(Secret::Code(code_at(&text, Timestamp::now())?));
        }
        Ok(Secret::Text(text))
    })
    .await
}
