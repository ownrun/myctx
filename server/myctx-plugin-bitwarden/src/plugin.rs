use std::time::Duration;

use myctx_net_guard::{ConnectError, Host};
use myctx_plugin_api::{
    self as api, Accounts, Approval, Connection, Failure, Login as SavedLogin, PasswordList,
    Passwords, Plugin, PluginError, Reason, Revealed, Settings, Tested, WantedSecret, Wording,
};
use myctx_types::{BitwardenSettings, BoxFuture, PluginKind, SyncMode};
use serde_json::{Map, Value};

use crate::client::check_server_url;
use crate::{
    ApiKey, ApprovedKey, Error, Login, Secret, SignIn, Target, check_login, list_items, reveal,
    start,
};

static WORDING: Wording = Wording {
    paused: "This password manager is paused. Resume it in Settings first.",
    login_locked: "Unable to unlock the saved API key of Bitwarden.",
    login_lost: "Unable to decrypt the saved API key of Bitwarden. Enter it again.",
    login_for_other_server: "Enter the API key again for another server.",
    login_changed_field: "api_key_changed",
};

/// Bitwarden and Vaultwarden.
pub struct BitwardenPlugin;

fn settings_of(settings: &BitwardenSettings) -> Result<Settings, PluginError> {
    let mut found = Settings {
        saved: Settings::json(settings)?,
        endpoint: format!("bitwarden:{}", settings.base_url),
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

fn login(connection: &Connection<'_>) -> Result<Login, PluginError> {
    let settings: BitwardenSettings = connection.settings()?;
    Ok(Login::new(&settings.base_url, connection.login.read()?)?)
}

fn hosts<'a>(connection: &Connection<'a>) -> &'a [Host] {
    &connection.limits.allowed_private_hosts
}

impl Plugin for BitwardenPlugin {
    fn kind(&self) -> PluginKind {
        PluginKind::Bitwarden
    }

    fn wording(&self) -> &'static Wording {
        &WORDING
    }

    fn check_settings(&self, entered: Value) -> Result<Settings, PluginError> {
        let entered: BitwardenSettings = serde_json::from_value(entered)
            .map_err(|err| PluginError::Invalid(format!("Invalid Bitwarden settings: {err}.")))?;
        settings_of(&BitwardenSettings {
            base_url: check_server_url(&entered.base_url)?.to_string(),
        })
    }

    fn read_settings(&self, saved: Value) -> Result<Settings, PluginError> {
        let saved = serde_json::from_value(saved).map_err(|err| {
            anyhow::anyhow!("invalid ingest.plugins.config Bitwarden JSON: {err}")
        })?;
        settings_of(&saved)
    }

    fn check_login(&self, entered: &SavedLogin) -> Result<SavedLogin, PluginError> {
        let key: ApiKey = entered.read().map_err(|_other_fields| {
            PluginError::Invalid(
                "Bitwarden needs an email address and the personal API key.".to_owned(),
            )
        })?;
        SavedLogin::of(&key.checked()?)
    }

    fn test<'a>(
        &'a self,
        connection: &'a Connection<'a>,
    ) -> BoxFuture<'a, Result<Tested, PluginError>> {
        Box::pin(async move {
            check_login(&login(connection)?, hosts(connection)).await?;
            Ok(Tested::default())
        })
    }

    fn explain(&self, err: &PluginError) -> &'static str {
        match err {
            PluginError::Unavailable(failure) => match failure.reason {
                Reason::TimedOut => "The connection to Bitwarden timed out.",
                Reason::LoginRefused => {
                    "Bitwarden refused the API key, or the email address belongs to another account."
                }
                Reason::Redirected => {
                    "Bitwarden returned a redirect. Use the address that it leads to."
                }
                Reason::Tls | Reason::Other => "Unable to connect to Bitwarden.",
            },
            PluginError::TooLarge(_) => "The answer of Bitwarden is too large.",
            PluginError::Invalid(_) => {
                "Check the address and the API key of Bitwarden in Settings. The address must start with https, unless the server allows its private host."
            }
            PluginError::Refused(_) => {
                "This vault cannot be read. Sign in to the account once with an app of Bitwarden. An account with the new encryption of Bitwarden is not supported yet."
            }
            PluginError::Validation(_)
            | PluginError::NotFound
            | PluginError::Changed(_)
            | PluginError::WrongFile(_)
            | PluginError::Other(_) => "Temporarily unable to read this vault of Bitwarden.",
        }
    }

    fn accounts(&self) -> Option<&dyn Accounts> {
        Some(self)
    }

    fn passwords(&self) -> Option<&dyn Passwords> {
        Some(self)
    }
}

impl Accounts for BitwardenPlugin {
    fn name(&self, login: &SavedLogin) -> Result<String, PluginError> {
        Ok(login.read::<ApiKey>()?.email.clone())
    }

    /// An API key belongs to one account.
    fn rename(&self, login: &SavedLogin, name: &str) -> Result<SavedLogin, PluginError> {
        if name.trim().to_lowercase() != self.name(login)? {
            return Err(PluginError::Invalid(
                "Enter the API key again for another email address.".to_owned(),
            ));
        }
        Ok(login.clone())
    }
}

impl Passwords for BitwardenPlugin {
    fn start<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        secret: Option<WantedSecret>,
    ) -> BoxFuture<'a, Result<api::Started, PluginError>> {
        Box::pin(async move {
            let target = secret.map(|wanted| Target {
                item: wanted.item,
                secret: wanted.key,
                revision: wanted.revision,
            });
            let started = start(&login(connection)?, target, hosts(connection)).await?;
            Ok(api::Started {
                sign_in: api::SignIn::from_bytes(started.sign_in.to_bytes()?),
                words: started.phrase,
                ends_at: started.expires_at,
            })
        })
    }

    fn poll<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        sign_in: &'a api::SignIn,
    ) -> BoxFuture<'a, Result<api::Answer, PluginError>> {
        Box::pin(async move {
            let sign_in = SignIn::from_bytes(sign_in.as_bytes())?;
            Ok(match sign_in.poll(hosts(connection)).await? {
                crate::Answer::Waiting => api::Answer::Waiting,
                crate::Answer::Approved(ApprovedKey(key)) => {
                    api::Answer::Approved(Approval::new(key))
                }
                crate::Answer::Denied => api::Answer::Denied,
                crate::Answer::Gone => api::Answer::Gone,
            })
        })
    }

    fn list<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        sign_in: api::SignIn,
        approval: Approval,
    ) -> BoxFuture<'a, Result<PasswordList, PluginError>> {
        Box::pin(async move {
            let sign_in = SignIn::from_bytes(sign_in.as_bytes())?;
            let key = ApprovedKey(approval.into_key());
            Ok(list_items(&login(connection)?, sign_in, key, hosts(connection)).await?)
        })
    }

    fn reveal<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        sign_in: api::SignIn,
        approval: Approval,
    ) -> BoxFuture<'a, Result<Revealed, PluginError>> {
        Box::pin(async move {
            let sign_in = SignIn::from_bytes(sign_in.as_bytes())?;
            let key = ApprovedKey(approval.into_key());
            let secret = reveal(&login(connection)?, sign_in, key, hosts(connection)).await?;
            Ok(match secret {
                Secret::Text(secret) => Revealed {
                    secret,
                    valid_until: None,
                },
                Secret::Code(code) => Revealed {
                    secret: code.code,
                    valid_until: Some(code.valid_until),
                },
            })
        })
    }
}

impl From<Error> for PluginError {
    fn from(error: Error) -> Self {
        let text = format!("Bitwarden: {error}.");
        let reason = match &error {
            Error::InvalidAddress
            | Error::NotHttps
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
    use myctx_types::BitwardenLogin;
    use serde_json::json;

    use super::*;

    #[test]
    fn the_settings_keep_a_plain_address() -> anyhow::Result<()> {
        let checked = BitwardenPlugin
            .check_settings(json!({"base_url": " https://vault.example.com/ ", "other": 1}))?;
        assert_eq!(
            checked.saved,
            json!({"base_url": "https://vault.example.com", "sync_mode": "manual"})
        );
        assert_eq!(checked.endpoint, "bitwarden:https://vault.example.com");
        assert_eq!(
            BitwardenPlugin.read_settings(checked.saved.clone())?,
            checked
        );
        let refused = BitwardenPlugin.check_settings(json!({"base_url": "vault"}));
        assert!(matches!(refused, Err(PluginError::Invalid(_))));
        Ok(())
    }

    #[test]
    fn what_a_person_can_change_is_not_called_temporary() {
        let explain = |error: Error| BitwardenPlugin.explain(&error.into());
        assert!(explain(Error::NotHttps).contains("must start with https"));
        assert!(explain(Error::NoKeyPair).contains("Sign in to the account once"));
        assert!(explain(Error::NewEncryption).contains("not supported yet"));
        assert!(explain(Error::Stopped).contains("Temporarily"));
    }

    /// The database has keys with these names. Without its device, a key would sign in as a new device.
    #[test]
    fn a_key_that_was_saved_before_stays_the_same() -> anyhow::Result<()> {
        let saved = r#"{"email":"alice@example.com","client_id":"user.00000000-0000-4000-8000-000000000001","client_secret":"SECRET","device":"00000000-0000-7000-8000-000000000002"}"#;
        let login = SavedLogin::from_json(zeroize::Zeroizing::new(saved.as_bytes().to_vec()));
        assert_eq!(
            BitwardenPlugin.check_login(&login)?.as_json(),
            saved.as_bytes()
        );
        Ok(())
    }

    #[test]
    fn a_saved_key_keeps_its_device_and_its_account() -> anyhow::Result<()> {
        let entered = |email: &str| {
            SavedLogin::of(&BitwardenLogin {
                email: email.to_owned(),
                client_id: "user.00000000-0000-4000-8000-000000000001".to_owned(),
                client_secret: " SECRET ".to_owned(),
            })
        };
        let saved = BitwardenPlugin.check_login(&entered(" Alice@Example.com ")?)?;
        let again = BitwardenPlugin.check_login(&saved)?;
        assert_eq!(again.as_json(), saved.as_json());
        assert_eq!(BitwardenPlugin.name(&saved)?, "alice@example.com");
        let key: ApiKey = saved.read()?;
        assert_eq!(key.client_secret, "SECRET");
        let other: ApiKey = BitwardenPlugin
            .check_login(&entered("alice@example.com")?)?
            .read()?;
        assert_ne!(key.device, other.device);

        let kept = BitwardenPlugin.rename(&saved, "Alice@example.com")?;
        assert_eq!(kept.as_json(), saved.as_json());
        let refused = BitwardenPlugin.rename(&saved, "bob@example.com");
        assert!(matches!(refused, Err(PluginError::Invalid(_))));
        let refused = BitwardenPlugin.check_login(&SavedLogin::of(&json!({"email": "a@b"}))?);
        assert!(matches!(refused, Err(PluginError::Invalid(_))));
        Ok(())
    }
}
