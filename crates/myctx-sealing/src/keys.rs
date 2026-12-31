//! The data key as the server holds it.
use std::sync::Arc;

use myctx_secret::SecretBytes;
use myctx_types::{MailChangeUuid, RecordText, RecordUuid, VersionUuid};

use crate::data_key::{DataKey, LoginPlace, OpenError, SealError};
use crate::sealed_key::OpenedKey;
use crate::sealed_value::SealedValue;

#[derive(Debug, thiserror::Error)]
pub enum KeysError {
    #[error("there is no data key")]
    NoDataKey,
    #[error("there is no restore key, so nothing new can become sensitive")]
    NoRestoreKey,
    #[error(transparent)]
    Seal(#[from] SealError),
    #[error(transparent)]
    Open(#[from] OpenError),
}

/// Encrypts and opens sensitive texts and logins. Without a data key the rest of the server works, and only these
/// operations fail.
#[derive(Debug, Clone, Default)]
pub struct Keys {
    data_key: Option<Arc<DataKey>>,
    /// Without one, a lost main key would lose the texts, so nothing new becomes sensitive. People can enter a login
    /// again.
    has_restore_key: bool,
}

impl From<OpenedKey> for Keys {
    fn from(opened: OpenedKey) -> Self {
        Self {
            has_restore_key: opened.restore_key().is_some(),
            data_key: Some(Arc::new(opened.key)),
        }
    }
}

impl Keys {
    fn key(&self) -> Result<&DataKey, KeysError> {
        self.data_key.as_deref().ok_or(KeysError::NoDataKey)
    }

    fn key_for_new_texts(&self) -> Result<&DataKey, KeysError> {
        let key = self.key()?;
        if !self.has_restore_key {
            return Err(KeysError::NoRestoreKey);
        }
        Ok(key)
    }

    /// Fails if no login can be saved.
    pub fn require_for_logins(&self) -> Result<(), KeysError> {
        self.key().map(|_key| ())
    }

    /// Fails if nothing can become sensitive.
    pub fn require_for_texts(&self) -> Result<(), KeysError> {
        self.key_for_new_texts().map(|_key| ())
    }

    pub fn has_restore_key(&self) -> bool {
        self.has_restore_key
    }

    /// Names the key in logs. It says nothing about the key itself.
    pub fn id(&self) -> Option<String> {
        self.data_key.as_ref().map(|key| key.id().to_string())
    }

    pub fn seal_text(
        &self,
        record: RecordUuid,
        text: &RecordText,
    ) -> Result<SealedValue, KeysError> {
        self.key_for_new_texts()?
            .seal_text(record, text)
            .map_err(KeysError::from)
    }

    pub fn open_text(
        &self,
        record: RecordUuid,
        sealed: &SealedValue,
    ) -> Result<RecordText, KeysError> {
        self.key()?
            .open_text(record, sealed)
            .map_err(KeysError::from)
    }

    pub fn seal_upload(
        &self,
        file: VersionUuid,
        description: &RecordText,
    ) -> Result<SealedValue, KeysError> {
        self.key_for_new_texts()?
            .seal_upload(file, description)
            .map_err(KeysError::from)
    }

    pub fn open_upload(
        &self,
        file: VersionUuid,
        sealed: &SealedValue,
    ) -> Result<RecordText, KeysError> {
        self.key()?
            .open_upload(file, sealed)
            .map_err(KeysError::from)
    }

    pub fn seal_mail_change(
        &self,
        change: MailChangeUuid,
        mail: &SecretBytes,
    ) -> Result<SealedValue, KeysError> {
        self.key_for_new_texts()?
            .seal_mail_change(change, mail)
            .map_err(KeysError::from)
    }

    pub fn open_mail_change(
        &self,
        change: MailChangeUuid,
        sealed: &SealedValue,
    ) -> Result<SecretBytes, KeysError> {
        self.key()?
            .open_mail_change(change, sealed)
            .map_err(KeysError::from)
    }

    pub fn seal_login(
        &self,
        place: &LoginPlace<'_>,
        login: &SecretBytes,
    ) -> Result<SealedValue, KeysError> {
        self.key()?
            .seal_login(place, login)
            .map_err(KeysError::from)
    }

    pub fn open_login(
        &self,
        place: &LoginPlace<'_>,
        sealed: &SealedValue,
    ) -> Result<SecretBytes, KeysError> {
        self.key()?
            .open_login(place, sealed)
            .map_err(KeysError::from)
    }
}

#[cfg(test)]
mod tests {
    use myctx_age_keys::{AgeIdentities, ClassicalKeys, new_identity};
    use myctx_types::{ConnectedAccountEndpoint, ConnectedAccountUuid, ConnectorKind, UserId};

    use super::*;
    use crate::sealed_key::SealedKey;

    #[test]
    fn without_a_restore_key_only_logins_are_saved() -> anyhow::Result<()> {
        let (private, _) = new_identity()?;
        let main = AgeIdentities::parse(private.as_ref(), ClassicalKeys::Refused)?;
        let (sealed, _) = SealedKey::generate(&main, None)?;
        let (_, restore) = new_identity()?;
        let (_, with_restore_key) = sealed.open(&main)?.reseal(&main, Some(&restore))?;
        let (before, keys) = (
            Keys::from(with_restore_key),
            Keys::from(sealed.open(&main)?),
        );

        let place = LoginPlace {
            connected_account: ConnectedAccountUuid::now_v7(),
            owner: UserId::parse("01a2d000-0000-7000-8000-000000000001")?,
            endpoint: &ConnectedAccountEndpoint::of(
                ConnectorKind::Imap,
                "imap.example.com:993:implicit",
            ),
            part: None,
        };
        let login = keys.seal_login(&place, &b"DEMO"[..].into())?;
        assert_eq!(keys.open_login(&place, &login)?.expose(), b"DEMO");
        keys.require_for_logins()?;

        let (record, file) = (RecordUuid::now_v7(), VersionUuid::now_v7());
        let text: RecordText = "DEMO".parse()?;
        let refused = [
            keys.require_for_texts().err(),
            keys.seal_text(record, &text).err(),
            keys.seal_upload(file, &text).err(),
        ];
        assert!(
            refused
                .iter()
                .all(|error| matches!(error, Some(KeysError::NoRestoreKey))),
            "{refused:?}"
        );
        // Somebody put back the row from before the restore key. What is sensitive stays readable.
        let sealed = before.seal_text(record, &text)?;
        assert_eq!(keys.open_text(record, &sealed)?, text);
        Ok(())
    }
}
