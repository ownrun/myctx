//! The logins of connected services, encrypted with the data key.

use myctx_caller::ServiceError;
use myctx_sealing::Keys;
use myctx_sealing::{LoginPlace, SealedValue};
use myctx_secret::SecretBytes;
use myctx_types::{ConnectedAccountEndpoint, ConnectedAccountUuid, UserId};

use crate::records::texts::key_error;

/// Whose login it is and where it is sent. A login opens only for the same connected account, owner and server, so a changed row
/// cannot send a password elsewhere.
#[derive(Debug, Clone)]
pub struct LoginBinding {
    connected_account: ConnectedAccountUuid,
    owner: UserId,
    endpoint: ConnectedAccountEndpoint,
}

impl LoginBinding {
    pub fn new(
        connected_account: ConnectedAccountUuid,
        owner: UserId,
        endpoint: &ConnectedAccountEndpoint,
    ) -> Self {
        Self {
            connected_account,
            owner,
            endpoint: endpoint.clone(),
        }
    }

    fn place(&self) -> LoginPlace<'_> {
        LoginPlace {
            connected_account: self.connected_account,
            owner: self.owner,
            endpoint: &self.endpoint,
            part: None,
        }
    }

    pub fn seal(&self, keys: &Keys, login: &SecretBytes) -> Result<SealedValue, ServiceError> {
        keys.seal_login(&self.place(), login).map_err(key_error)
    }

    pub fn open(&self, keys: &Keys, sealed: &SealedValue) -> Result<SecretBytes, ServiceError> {
        keys.open_login(&self.place(), sealed).map_err(key_error)
    }

    /// Something else that belongs to the connected account. It never opens as the login or as a part with another name.
    fn part<'a>(&'a self, name: &'a str) -> LoginPlace<'a> {
        LoginPlace {
            part: Some(name),
            ..self.place()
        }
    }

    pub(super) fn seal_part(
        &self,
        keys: &Keys,
        name: &str,
        data: &SecretBytes,
    ) -> Result<SealedValue, ServiceError> {
        keys.seal_login(&self.part(name), data).map_err(key_error)
    }

    pub(super) fn open_part(
        &self,
        keys: &Keys,
        name: &str,
        sealed: &SealedValue,
    ) -> Result<SecretBytes, ServiceError> {
        keys.open_login(&self.part(name), sealed).map_err(key_error)
    }
}

#[cfg(test)]
mod tests {
    use myctx_test_database::new_data_key;
    use myctx_types::ConnectorKind;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn a_login_opens_only_for_its_connected_account_owner_and_server() -> anyhow::Result<()> {
        let keys = Keys::from(new_data_key()?.1);
        let (connected_account, owner) = (
            ConnectedAccountUuid::now_v7(),
            UserId::from_non_nil(Uuid::now_v7())?,
        );
        let mailbox = |server| ConnectedAccountEndpoint::of(ConnectorKind::Imap, server);
        let endpoint = &mailbox("imap.example.com:993:implicit");
        let binding = LoginBinding::new(connected_account, owner, endpoint);
        let password: SecretBytes = br#"{"password":"app-password"}"#[..].into();
        let login = binding.seal(&keys, &password)?;
        let open = |connected_account, owner, endpoint: &ConnectedAccountEndpoint| {
            LoginBinding::new(connected_account, owner, endpoint).open(&keys, &login)
        };
        let opened = open(connected_account, owner, endpoint)?;
        assert_eq!(opened.expose(), password.expose());
        assert!(open(ConnectedAccountUuid::now_v7(), owner, endpoint).is_err());
        let other = UserId::from_non_nil(Uuid::now_v7())?;
        assert!(open(connected_account, other, endpoint).is_err());
        [
            mailbox("evil.example.com:993:implicit"),
            ConnectedAccountEndpoint::of(ConnectorKind::Paperless, "imap.example.com:993:implicit"),
        ]
        .into_iter()
        .for_each(|endpoint| {
            assert!(
                open(connected_account, owner, &endpoint).is_err(),
                "{endpoint}"
            )
        });
        assert!(binding.open(&Keys::default(), &login).is_err());
        Ok(())
    }

    #[test]
    fn a_part_of_a_connected_account_opens_only_as_itself() -> anyhow::Result<()> {
        let keys = Keys::from(new_data_key()?.1);
        let (connected_account, owner) = (
            ConnectedAccountUuid::now_v7(),
            UserId::from_non_nil(Uuid::now_v7())?,
        );
        let vault = |server| ConnectedAccountEndpoint::of(ConnectorKind::Bitwarden, server);
        let binding = LoginBinding::new(
            connected_account,
            owner,
            &vault("https://vault.example.com"),
        );
        let list = binding.seal_part(&keys, "list", &b"{}"[..].into())?;
        assert_eq!(binding.open_part(&keys, "list", &list)?.expose(), b"{}");
        assert!(binding.open_part(&keys, "other", &list).is_err());
        assert!(binding.open(&keys, &list).is_err());
        let login = binding.seal(&keys, &b"{}"[..].into())?;
        assert!(binding.open_part(&keys, "list", &login).is_err());
        let moved = LoginBinding::new(connected_account, owner, &vault("https://evil.example.com"));
        assert!(moved.open_part(&keys, "list", &list).is_err());
        Ok(())
    }
}
