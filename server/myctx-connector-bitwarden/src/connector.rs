use std::time::Duration;

use myctx_connector_api::{
    self as api, Approval, Connection, Connector, ConnectorError, Failure, Login as SavedLogin,
    PasswordList, Passwords, Reason, Revealed, Settings, Tested, Usernames, WantedSecret, Wording,
};
use myctx_net_guard::{ConnectError, Host};
use myctx_types::{
    BitwardenSettings, BoxFuture, ConnectedAccountEndpoint, ConnectorKind, SyncMode,
};
use serde_json::{Map, Value};

use crate::client::normalize;
use crate::{ApiKey, Error, Login, SignIn, Target, check_login, list_items, reveal, start};

static WORDING: Wording = Wording {
    paused: "This password manager is paused. Resume it in Settings first.",
    login_locked: "Unable to unlock the saved API key of Bitwarden.",
    login_lost: "Unable to decrypt the saved API key of Bitwarden. Enter it again.",
    login_for_other_server: "Enter the API key again for another server.",
    login_changed_field: "api_key_changed",
};

/// Bitwarden and Vaultwarden.
pub struct BitwardenConnector;

fn settings_of(settings: &BitwardenSettings) -> Result<Settings, ConnectorError> {
    let mut found = Settings {
        saved: Settings::json(settings)?,
        endpoint: ConnectedAccountEndpoint::of(ConnectorKind::Bitwarden, &settings.base_url),
        sync_mode: SyncMode::Manual,
        // It never syncs on its own.
        sync_every: Duration::from_secs(300),
        parts: Vec::new(),
        saves_files: false,
        noted: Map::from_iter([("base_url".to_owned(), settings.base_url.as_str().into())]),
    };
    found.set_sync_mode(SyncMode::Manual);
    Ok(found)
}

fn login(connection: &Connection<'_>) -> Result<Login, ConnectorError> {
    let settings: BitwardenSettings = connection.settings()?;
    Ok(Login::new(&settings.base_url, connection.login.read()?)?)
}

fn hosts<'a>(connection: &Connection<'a>) -> &'a [Host] {
    &connection.limits.allowed_private_hosts
}

impl Connector for BitwardenConnector {
    fn kind(&self) -> ConnectorKind {
        ConnectorKind::Bitwarden
    }

    fn wording(&self) -> &'static Wording {
        &WORDING
    }

    fn check_settings(&self, entered: Value) -> Result<Settings, ConnectorError> {
        let entered: BitwardenSettings = serde_json::from_value(entered).map_err(|err| {
            ConnectorError::Invalid(format!("Invalid Bitwarden settings: {err}."))
        })?;
        settings_of(&BitwardenSettings {
            base_url: normalize(&entered.base_url)?,
        })
    }

    fn read_settings(&self, saved: Value) -> Result<Settings, ConnectorError> {
        let saved = serde_json::from_value(saved).map_err(|err| {
            anyhow::anyhow!("invalid ingest.connected_accounts.config Bitwarden JSON: {err}")
        })?;
        settings_of(&saved)
    }

    fn check_login(&self, entered: &SavedLogin) -> Result<SavedLogin, ConnectorError> {
        let key: ApiKey = entered.read().map_err(|_other_fields| {
            ConnectorError::Invalid(
                "Bitwarden needs an email address and the personal API key.".to_owned(),
            )
        })?;
        SavedLogin::of(&key.checked()?)
    }

    fn test<'a>(
        &'a self,
        connection: &'a Connection<'a>,
    ) -> BoxFuture<'a, Result<Tested, ConnectorError>> {
        Box::pin(async move {
            check_login(&login(connection)?, hosts(connection)).await?;
            Ok(Tested::default())
        })
    }

    fn explain(&self, err: &ConnectorError) -> &'static str {
        match err {
            ConnectorError::Unavailable(failure) => match failure.reason {
                Reason::TimedOut => "The connection to Bitwarden timed out.",
                Reason::LoginRefused => {
                    "Bitwarden refused the API key, or the email address belongs to another account."
                }
                Reason::Redirected => {
                    "Bitwarden returned a redirect. Use the address that it leads to."
                }
                Reason::Tls | Reason::Other => "Unable to connect to Bitwarden.",
            },
            ConnectorError::TooLarge(_) => "The answer of Bitwarden is too large.",
            ConnectorError::Invalid(_) => {
                "Check the address and the API key of Bitwarden in Settings. The address must start with https, unless the server allows its private host."
            }
            ConnectorError::Refused(_) => {
                "This vault cannot be read. Sign in to the account once with an app of Bitwarden. An account with the new encryption of Bitwarden is not supported yet."
            }
            ConnectorError::Validation(_)
            | ConnectorError::NotFound
            | ConnectorError::Changed(_)
            | ConnectorError::WrongFile(_)
            | ConnectorError::Other(_) => "Temporarily unable to read this vault of Bitwarden.",
        }
    }

    fn usernames(&self) -> Option<&dyn Usernames> {
        Some(self)
    }

    fn passwords(&self) -> Option<&dyn Passwords> {
        Some(self)
    }
}

impl Usernames for BitwardenConnector {
    fn name(&self, login: &SavedLogin) -> Result<String, ConnectorError> {
        Ok(login.read::<ApiKey>()?.email.clone())
    }

    /// An API key belongs to one account.
    fn rename(&self, login: &SavedLogin, name: &str) -> Result<SavedLogin, ConnectorError> {
        if name.trim().to_lowercase() != self.name(login)? {
            return Err(ConnectorError::Invalid(
                "Enter the API key again for another email address.".to_owned(),
            ));
        }
        Ok(login.clone())
    }
}

impl Passwords for BitwardenConnector {
    fn start<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        secret: Option<WantedSecret>,
    ) -> BoxFuture<'a, Result<api::Started, ConnectorError>> {
        Box::pin(async move {
            let target = secret.map(|wanted| Target {
                item: wanted.item,
                secret: wanted.key,
                revision: wanted.revision,
            });
            let started = start(&login(connection)?, target, hosts(connection)).await?;
            Ok(api::Started {
                sign_in: api::SignIn::new(started.sign_in.to_bytes()?),
                words: started.phrase,
                ends_at: started.expires_at,
            })
        })
    }

    fn poll<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        sign_in: &'a api::SignIn,
    ) -> BoxFuture<'a, Result<api::Answer, ConnectorError>> {
        Box::pin(async move {
            let sign_in = SignIn::from_bytes(sign_in.as_ref())?;
            Ok(sign_in.poll(hosts(connection)).await?)
        })
    }

    fn list<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        sign_in: api::SignIn,
        approval: Approval,
    ) -> BoxFuture<'a, Result<PasswordList, ConnectorError>> {
        Box::pin(async move {
            let sign_in = SignIn::from_bytes(sign_in.as_ref())?;
            Ok(list_items(&login(connection)?, sign_in, approval, hosts(connection)).await?)
        })
    }

    fn reveal<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        sign_in: api::SignIn,
        approval: Approval,
    ) -> BoxFuture<'a, Result<Revealed, ConnectorError>> {
        Box::pin(async move {
            let sign_in = SignIn::from_bytes(sign_in.as_ref())?;
            Ok(reveal(&login(connection)?, sign_in, approval, hosts(connection)).await?)
        })
    }
}

impl From<Error> for ConnectorError {
    fn from(error: Error) -> Self {
        let text = format!("Bitwarden: {error}.");
        let reason = match &error {
            Error::InvalidAddress
            | Error::Address(ConnectError::NotHttps)
            | Error::InvalidEmail
            | Error::InvalidApiKey => return Self::Invalid(text),
            Error::NewEncryption | Error::NoKeyPair => return Self::Refused(text),
            Error::TooLarge(_) | Error::TooManyItems(_) => return Self::TooLarge(text),
            Error::Expired
            | Error::OtherApproval
            | Error::ItemGone
            | Error::ItemChanged
            | Error::NoSuchSecret
            | Error::Reprompt => return Self::Changed(text),
            Error::InvalidSavedData | Error::Crypto(_) | Error::Totp(_) | Error::Stopped => {
                return Self::Other(error.into());
            }
            Error::Address(ConnectError::TimedOut(_)) => Reason::TimedOut,
            Error::Connection(source) if source.is_timeout() => Reason::TimedOut,
            Error::LoginRefused => Reason::LoginRefused,
            Error::Redirect => Reason::Redirected,
            Error::Address(_)
            | Error::Connection(_)
            | Error::Status(_)
            | Error::UnexpectedAnswer => Reason::Other,
        };
        Self::Unavailable(Failure {
            reason,
            error: anyhow::Error::new(error).context(text),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_settings_keep_a_plain_address() -> anyhow::Result<()> {
        let checked = BitwardenConnector
            .check_settings(json!({"base_url": " https://vault.example.com/ ", "other": 1}))?;
        assert_eq!(
            checked.saved,
            json!({"base_url": "https://vault.example.com", "sync_mode": "manual"})
        );
        assert_eq!(
            checked.endpoint.to_string(),
            "bitwarden:https://vault.example.com"
        );
        assert_eq!(
            BitwardenConnector.read_settings(checked.saved.clone())?,
            checked
        );
        // Saved settings are not cleaned up again, because their login opens only for the text that they had.
        let saved = json!({"base_url": "https://vault.example.com/", "sync_mode": "manual"});
        assert_eq!(
            BitwardenConnector
                .read_settings(saved)?
                .endpoint
                .to_string(),
            "bitwarden:https://vault.example.com/"
        );
        // An address that nobody can look up was saved before. It still opens, so that the person can correct it.
        let wrong = json!({"base_url": "https://vault..example.com", "sync_mode": "manual"});
        BitwardenConnector.read_settings(wrong)?;
        let refused = BitwardenConnector.check_settings(json!({"base_url": "vault"}));
        assert!(matches!(refused, Err(ConnectorError::Invalid(_))));
        Ok(())
    }

    #[test]
    fn what_a_person_can_change_is_not_called_temporary() {
        let explain = |error: Error| BitwardenConnector.explain(&error.into());
        assert!(explain(ConnectError::NotHttps.into()).contains("must start with https"));
        assert!(explain(Error::NoKeyPair).contains("Sign in to the account once"));
        assert!(explain(Error::NewEncryption).contains("not supported yet"));
        assert!(explain(Error::Stopped).contains("Temporarily"));
    }

    /// The database has keys with these names. Without its device, a key would sign in as a new device.
    #[test]
    fn a_key_that_was_saved_before_stays_the_same() -> anyhow::Result<()> {
        let saved = r#"{"email":"alice@example.com","client_id":"user.00000000-0000-4000-8000-000000000001","client_secret":"SECRET","device":"00000000-0000-7000-8000-000000000002"}"#;
        let login = SavedLogin::from_json(saved.as_bytes().into());
        assert_eq!(
            BitwardenConnector.check_login(&login)?.as_json(),
            saved.as_bytes()
        );
        Ok(())
    }

    /// The JSON of the console, or of an older version that did not trim it.
    #[test]
    fn a_saved_key_keeps_its_device_and_its_account() -> anyhow::Result<()> {
        const ID: &str = "user.00000000-0000-4000-8000-000000000001";
        let entered = |email: &str| {
            let json = format!(
                r#"{{"email":"{email}","client_id":" {ID} ","client_secret":" SECRET\n"}}"#
            );
            SavedLogin::from_json(json.into_bytes().into())
        };
        let saved = BitwardenConnector.check_login(&entered(" Alice@Example.com "))?;
        let key: ApiKey = saved.read()?;
        let expected = format!(
            r#"{{"email":"alice@example.com","client_id":"{ID}","client_secret":"SECRET","device":"{}"}}"#,
            key.device
        );
        assert_eq!(str::from_utf8(saved.as_json())?, expected);
        let again = BitwardenConnector.check_login(&saved)?;
        assert_eq!(again.as_json(), saved.as_json());
        assert_eq!(BitwardenConnector.name(&saved)?, "alice@example.com");
        let other: ApiKey = BitwardenConnector
            .check_login(&entered("alice@example.com"))?
            .read()?;
        assert_ne!(key.device, other.device);

        let kept = BitwardenConnector.rename(&saved, "Alice@example.com")?;
        assert_eq!(kept.as_json(), saved.as_json());
        let refused = BitwardenConnector.rename(&saved, "bob@example.com");
        assert!(matches!(refused, Err(ConnectorError::Invalid(_))));
        let refused = BitwardenConnector.check_login(&SavedLogin::of(&json!({"email": "a@b"}))?);
        assert!(matches!(refused, Err(ConnectorError::Invalid(_))));
        Ok(())
    }
}
