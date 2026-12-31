//! The texts of records as the database has them: readable, or encrypted if the record is sensitive.
use myctx_caller::ServiceError;
use myctx_sealing::{Keys, KeysError, SealedValue};
use myctx_transactions::{RowValidated as _, from_sqlx};
use myctx_types::{RecordText, RecordUuid};
use sqlx::Row as _;
use sqlx::postgres::PgRow;

/// What a person reads if something cannot be encrypted or opened.
pub fn key_error(err: KeysError) -> ServiceError {
    match err {
        KeysError::NoDataKey => ServiceError::Unavailable(
            "This server has no key for sensitive records and logins. Its administrator can add one with `myctx db migrate`.".into(),
        ),
        KeysError::NoRestoreKey => ServiceError::Unavailable(
            "Nothing can become sensitive on this server yet, because it has no restore key. Its administrator can make one with `myctx db key new`, set its public part as MYCTX_RESTORE_RECIPIENT and run `myctx db migrate`.".into(),
        ),
        KeysError::Seal(err) => ServiceError::Internal(err.into()),
        KeysError::Open(err) => ServiceError::Internal(err.into()),
    }
}

/// Reads encrypted columns.
pub trait RowSealed {
    fn sealed(&self, column: &str) -> Result<SealedValue, ServiceError>;

    fn opt_sealed(&self, column: &str) -> Result<Option<SealedValue>, ServiceError>;
}

impl RowSealed for PgRow {
    fn sealed(&self, column: &str) -> Result<SealedValue, ServiceError> {
        sealed_value(self.try_get(column).map_err(from_sqlx)?)
    }

    fn opt_sealed(&self, column: &str) -> Result<Option<SealedValue>, ServiceError> {
        let raw: Option<Vec<u8>> = self.try_get(column).map_err(from_sqlx)?;
        raw.map(sealed_value).transpose()
    }
}

fn sealed_value(raw: Vec<u8>) -> Result<SealedValue, ServiceError> {
    SealedValue::try_new(raw).map_err(|err| ServiceError::Internal(err.into()))
}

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
        open_sealed: impl FnOnce(&SealedValue) -> Result<RecordText, KeysError>,
    ) -> Result<RecordText, ServiceError> {
        match self {
            Self::Readable(text) => Ok(text.clone()),
            Self::Sealed(sealed) => open_sealed(sealed).map_err(key_error),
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

/// The text of a record as PostgreSQL gets it.
pub(crate) fn stored_text(
    keys: &Keys,
    record: RecordUuid,
    sensitive: bool,
    text: RecordText,
) -> Result<StoredText, ServiceError> {
    Ok(if sensitive {
        StoredText::Sealed(keys.seal_text(record, &text).map_err(key_error)?)
    } else {
        StoredText::Readable(text)
    })
}

/// The text of a row with the columns `body` and `sealed`. It is missing if the caller may not read it.
pub fn text(
    keys: &Keys,
    record: RecordUuid,
    row: &PgRow,
) -> Result<Option<RecordText>, ServiceError> {
    match row.opt_sealed("sealed")? {
        Some(sealed) => keys.open_text(record, &sealed).map(Some).map_err(key_error),
        None => row.opt_validated("body"),
    }
}

/// A part of a text and the length of all of it. PostgreSQL has cut a readable text already, and its length is in
/// `body_total_chars`.
pub(crate) fn text_part(
    keys: &Keys,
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
    Ok(keys
        .open_text(record, &sealed)
        .map_err(key_error)?
        .page(start..end))
}

#[cfg(test)]
mod tests {
    use myctx_schema_tests::new_data_key;
    use myctx_sealing::SealedKey;

    use super::*;

    #[test]
    fn a_sensitive_text_is_never_stored_readable() -> anyhow::Result<()> {
        let (_, key, main_key) = new_data_key()?;
        let keys = Keys::from(key);
        let record = RecordUuid::now_v7();
        let text: RecordText = "DEMO".parse()?;
        let sealed = stored_text(&keys, record, true, text.clone())?;
        assert_eq!(sealed.readable(), "");
        assert!(sealed.sealed_bytes().is_some());
        let open = |stored: &StoredText| stored.open(|sealed| keys.open_text(record, sealed));
        assert_eq!(open(&sealed)?, text);
        let readable = stored_text(&keys, record, false, text.clone())?;
        assert_eq!(open(&readable)?, text);
        assert_eq!(
            (readable.readable(), readable.sealed_bytes()),
            ("DEMO", None)
        );

        // Without a key, or with one that would be lost with the main key, only ordinary texts can be saved.
        let without_restore_key = Keys::from(SealedKey::generate(&main_key, None)?.1);
        [Keys::default(), without_restore_key]
            .iter()
            .for_each(|keys| {
                let refused = stored_text(keys, record, true, text.clone()).err();
                assert!(
                    matches!(refused, Some(ServiceError::Unavailable(_))),
                    "{refused:?}"
                );
                assert!(stored_text(keys, record, false, text.clone()).is_ok());
            });
        Ok(())
    }
}
