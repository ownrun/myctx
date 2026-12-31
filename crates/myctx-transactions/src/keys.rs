//! The data key as the server holds it, and texts that may be encrypted with it.
use std::sync::Arc;

use anyhow::Context as _;
use myctx_age_keys::AgeIdentities;
use myctx_caller::ServiceError;
use myctx_sealing::{DataKey, LoginPlace, OpenedKey, SealedKey, SealedValue};
use myctx_secret::SecretBytes;
use myctx_types::{RecordText, RecordUuid, VersionUuid};
use sqlx::postgres::PgRow;
use sqlx::{PgExecutor, Row as _};

use crate::error::from_sqlx;
use crate::row::{RowValidated as _, sealed_value};

/// A text as the database has it: encrypted if its record is sensitive.
#[derive(Debug)]
pub enum StoredText {
    Readable(RecordText),
    Sealed(SealedValue),
}

impl StoredText {
    /// An encrypted text that was not in a column of its own.
    pub fn sealed(bytes: Vec<u8>) -> Result<Self, ServiceError> {
        sealed_value(bytes).map(Self::Sealed)
    }

    /// The text of a row with the column `sealed`, and this one for a readable text.
    pub fn from_row(row: &PgRow, readable: &str) -> Result<Self, ServiceError> {
        Ok(match row.opt_sealed("sealed")? {
            Some(sealed) => Self::Sealed(sealed),
            None => Self::Readable(row.validated(readable)?),
        })
    }

    /// `open_sealed` opens it if it is encrypted, with a function of [`Keys`].
    pub fn open(
        &self,
        open_sealed: impl FnOnce(&SealedValue) -> Result<RecordText, ServiceError>,
    ) -> Result<RecordText, ServiceError> {
        match self {
            Self::Readable(text) => Ok(text.clone()),
            Self::Sealed(sealed) => open_sealed(sealed),
        }
    }

    /// Empty if the text is encrypted.
    pub fn readable(&self) -> &str {
        match self {
            Self::Readable(text) => text.as_ref().expose(),
            Self::Sealed(_) => "",
        }
    }

    pub fn sealed_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Readable(_) => None,
            Self::Sealed(sealed) => Some(sealed.as_bytes()),
        }
    }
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
    /// Open the key that the database holds. A database without one, or from before the keys, gives an empty set.
    pub async fn load(
        db: impl PgExecutor<'_> + Copy,
        main_key: Option<&AgeIdentities>,
    ) -> anyhow::Result<Self> {
        let known: bool =
            sqlx::query_scalar("SELECT to_regprocedure('mcp.sealed_database_key()') IS NOT NULL")
                .fetch_one(db)
                .await?;
        if !known {
            return Ok(Self::default());
        }
        let row: Option<(Vec<u8>, Vec<u8>)> =
            sqlx::query_as("SELECT sealed, proof FROM mcp.sealed_database_key()")
                .fetch_optional(db)
                .await?;
        let Some((sealed, proof)) = row else {
            return Ok(Self::default());
        };
        let main_key = main_key.context(
            "the database has encrypted texts or logins, but MYCTX_MAIN_KEY_FILE and MYCTX_MAIN_KEY are missing (before: MYCTX_SERVER_KEY)",
        )?;
        Ok(SealedKey { sealed, proof }.open(main_key)?.into())
    }

    fn key(&self) -> Result<&DataKey, ServiceError> {
        self.data_key.as_deref().ok_or_else(|| {
            ServiceError::Unavailable(
                "This server has no key for sensitive records and logins. Its administrator can add one with `myctx db migrate`.".into(),
            )
        })
    }

    fn key_for_new_texts(&self) -> Result<&DataKey, ServiceError> {
        let key = self.key()?;
        if !self.has_restore_key {
            return Err(ServiceError::Unavailable(
                "Nothing can become sensitive on this server yet, because it has no restore key. Its administrator can make one with `myctx db key new`, set its public part as MYCTX_RESTORE_RECIPIENT and run `myctx db migrate`.".into(),
            ));
        }
        Ok(key)
    }

    /// Fails if no login can be saved.
    pub fn require_for_logins(&self) -> Result<(), ServiceError> {
        self.key().map(|_key| ())
    }

    /// Fails if nothing can become sensitive.
    pub fn require_for_texts(&self) -> Result<(), ServiceError> {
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
    ) -> Result<SealedValue, ServiceError> {
        self.key_for_new_texts()?
            .seal_text(record, text)
            .map_err(failed)
    }

    /// The text of a record as PostgreSQL gets it.
    pub fn stored_text(
        &self,
        record: RecordUuid,
        sensitive: bool,
        text: RecordText,
    ) -> Result<StoredText, ServiceError> {
        Ok(if sensitive {
            StoredText::Sealed(self.seal_text(record, &text)?)
        } else {
            StoredText::Readable(text)
        })
    }

    pub fn open_text(
        &self,
        record: RecordUuid,
        sealed: &SealedValue,
    ) -> Result<RecordText, ServiceError> {
        self.key()?.open_text(record, sealed).map_err(failed)
    }

    pub fn seal_upload(
        &self,
        file: VersionUuid,
        description: &RecordText,
    ) -> Result<SealedValue, ServiceError> {
        self.key_for_new_texts()?
            .seal_upload(file, description)
            .map_err(failed)
    }

    pub fn open_upload(
        &self,
        file: VersionUuid,
        sealed: &SealedValue,
    ) -> Result<RecordText, ServiceError> {
        self.key()?.open_upload(file, sealed).map_err(failed)
    }

    pub fn seal_login(
        &self,
        place: &LoginPlace<'_>,
        login: &SecretBytes,
    ) -> Result<SealedValue, ServiceError> {
        self.key()?.seal_login(place, login).map_err(failed)
    }

    pub fn open_login(
        &self,
        place: &LoginPlace<'_>,
        sealed: &SealedValue,
    ) -> Result<SecretBytes, ServiceError> {
        self.key()?.open_login(place, sealed).map_err(failed)
    }

    /// The text of a row with the columns `body` and `sealed`. It is missing if the caller may not read it.
    pub fn text(
        &self,
        record: RecordUuid,
        row: &PgRow,
    ) -> Result<Option<RecordText>, ServiceError> {
        match row.opt_sealed("sealed")? {
            Some(sealed) => self.open_text(record, &sealed).map(Some),
            None => row.opt_validated("body"),
        }
    }

    /// A part of a text and the length of all of it. PostgreSQL has cut a readable text already, and its length is in
    /// `body_total_chars`.
    pub fn text_part(
        &self,
        record: RecordUuid,
        row: &PgRow,
        offset: i32,
        max: i32,
    ) -> Result<(RecordText, i32), ServiceError> {
        let Some(sealed) = row.opt_sealed("sealed")? else {
            return Ok((
                row.validated("body")?,
                row.try_get("body_total_chars").map_err(from_sqlx)?,
            ));
        };
        let start = usize::try_from(offset).unwrap_or(0);
        let end = start.saturating_add(usize::try_from(max).unwrap_or(0));
        Ok(self.open_text(record, &sealed)?.page(start..end))
    }
}

fn failed(err: impl Into<anyhow::Error>) -> ServiceError {
    ServiceError::Internal(err.into())
}

#[cfg(test)]
mod tests {
    use myctx_age_keys::{ClassicalKeys, new_identity};
    use myctx_schema_tests::new_data_key;
    use myctx_types::{ConnectedAccountEndpoint, ConnectedAccountUuid, ConnectorKind, UserId};
    use uuid::Uuid;

    use super::*;

    #[test]
    fn a_sensitive_text_is_never_stored_readable() -> anyhow::Result<()> {
        let keys = Keys::from(new_data_key()?.1);
        let record = RecordUuid::now_v7();
        let text: RecordText = "DEMO".parse()?;
        let sealed = keys.stored_text(record, true, text.clone())?;
        assert_eq!(sealed.readable(), "");
        assert!(sealed.sealed_bytes().is_some());
        let open = |stored: &StoredText| stored.open(|sealed| keys.open_text(record, sealed));
        assert_eq!(open(&sealed)?, text);
        let readable = keys.stored_text(record, false, text.clone())?;
        assert_eq!(open(&readable)?, text);
        assert_eq!(
            (readable.readable(), readable.sealed_bytes()),
            ("DEMO", None)
        );

        // Without a key, only ordinary texts can be saved.
        let without_key = |sensitive| Keys::default().stored_text(record, sensitive, text.clone());
        assert!(without_key(true).is_err());
        assert!(without_key(false).is_ok());
        Ok(())
    }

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
            owner: UserId::from_non_nil(Uuid::now_v7())?,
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
            keys.stored_text(record, true, text.clone()).err(),
            keys.seal_upload(file, &text).err(),
        ];
        assert!(
            refused
                .iter()
                .all(|error| matches!(error, Some(ServiceError::Unavailable(_)))),
            "{refused:?}"
        );
        // Somebody put back the row from before the restore key. What is sensitive stays readable.
        let sealed = before.seal_text(record, &text)?;
        assert_eq!(keys.open_text(record, &sealed)?, text);
        Ok(())
    }
}
