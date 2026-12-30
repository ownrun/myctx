//! The database key as the server holds it, and texts that may be encrypted with it.
use std::sync::Arc;

use anyhow::Context as _;
use myctx_age_keys::AgeIdentities;
use myctx_caller::ServiceError;
use myctx_sealing::{DatabaseKey, LoginPlace, SealedKey};
use myctx_secret::SecretBytes;
use myctx_types::{OpenedText, RecordUuid, SealedValue, VersionUuid};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row as _};

use crate::error::from_sqlx;

/// Encrypts and opens sensitive texts and logins. Without a database key the rest of the server works, and only these
/// operations fail.
#[derive(Debug, Clone, Default)]
pub struct Keys(Option<Arc<DatabaseKey>>);

impl From<DatabaseKey> for Keys {
    fn from(key: DatabaseKey) -> Self {
        Self(Some(Arc::new(key)))
    }
}

impl Keys {
    /// Open the key that the database holds. A database without one, or from before the keys, gives an empty set.
    pub async fn load(pool: &PgPool, server_key: Option<&AgeIdentities>) -> anyhow::Result<Self> {
        let known: bool =
            sqlx::query_scalar("SELECT to_regprocedure('mcp.sealed_database_key()') IS NOT NULL")
                .fetch_one(pool)
                .await?;
        if !known {
            return Ok(Self::default());
        }
        let row: Option<(Vec<u8>, Vec<u8>)> =
            sqlx::query_as("SELECT sealed, proof FROM mcp.sealed_database_key()")
                .fetch_optional(pool)
                .await?;
        let Some((sealed, proof)) = row else {
            return Ok(Self::default());
        };
        let server_key = server_key.context(
            "the database has encrypted texts or logins, but MYCTX_SERVER_KEY_FILE and MYCTX_SERVER_KEY are missing",
        )?;
        Ok(SealedKey { sealed, proof }.open(server_key)?.key.into())
    }

    fn key(&self) -> Result<&DatabaseKey, ServiceError> {
        self.0.as_deref().ok_or_else(|| {
            ServiceError::Unavailable(
                "This server has no key for sensitive records and logins. Its administrator can add one with `myctx db migrate`.".into(),
            )
        })
    }

    /// Fails if there is no key.
    pub fn require(&self) -> Result<(), ServiceError> {
        self.key().map(|_key| ())
    }

    /// Names the key in logs. It says nothing about the key itself.
    pub fn id(&self) -> Option<String> {
        self.0.as_ref().map(|key| key.id().to_string())
    }

    pub fn seal_text(&self, record: RecordUuid, text: &str) -> Result<SealedValue, ServiceError> {
        self.key()?.seal_text(record, text).map_err(failed)
    }

    /// A text as PostgreSQL gets it. The text of a sensitive record is empty there, and encrypted beside it.
    pub fn stored_text<'a>(
        &self,
        record: RecordUuid,
        sensitive: bool,
        text: &'a str,
    ) -> Result<(&'a str, Option<SealedValue>), ServiceError> {
        if sensitive {
            Ok(("", Some(self.seal_text(record, text)?)))
        } else {
            Ok((text, None))
        }
    }

    pub fn open_text(
        &self,
        record: RecordUuid,
        sealed: &SealedValue,
    ) -> Result<OpenedText, ServiceError> {
        self.key()?.open_text(record, sealed).map_err(failed)
    }

    pub fn seal_upload(
        &self,
        file: VersionUuid,
        description: &str,
    ) -> Result<SealedValue, ServiceError> {
        self.key()?.seal_upload(file, description).map_err(failed)
    }

    pub fn open_upload(
        &self,
        file: VersionUuid,
        sealed: &SealedValue,
    ) -> Result<OpenedText, ServiceError> {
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
    ) -> Result<Option<OpenedText>, ServiceError> {
        match sealed(row)? {
            Some(sealed) => self.open_text(record, &sealed).map(Some),
            None => {
                let body: Option<String> = row.try_get("body").map_err(from_sqlx)?;
                Ok(body.map(|body| OpenedText::new(body.into())))
            }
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
    ) -> Result<(OpenedText, i32), ServiceError> {
        let Some(sealed) = sealed(row)? else {
            let body: String = row.try_get("body").map_err(from_sqlx)?;
            return Ok((
                OpenedText::new(body.into()),
                row.try_get("body_total_chars").map_err(from_sqlx)?,
            ));
        };
        let text = self.open_text(record, &sealed)?;
        let text = text.as_ref().expose();
        let part: String = text
            .chars()
            .skip(usize::try_from(offset).unwrap_or(0))
            .take(usize::try_from(max).unwrap_or(0))
            .collect();
        Ok((
            OpenedText::new(part.into()),
            i32::try_from(text.chars().count()).unwrap_or(i32::MAX),
        ))
    }
}

fn failed(err: impl Into<anyhow::Error>) -> ServiceError {
    ServiceError::Internal(err.into())
}

/// The column `sealed` of a row.
pub fn sealed(row: &PgRow) -> Result<Option<SealedValue>, ServiceError> {
    row.try_get::<Option<Vec<u8>>, _>("sealed")
        .map_err(from_sqlx)?
        .map(|bytes| SealedValue::try_new(bytes).map_err(|err| ServiceError::Internal(err.into())))
        .transpose()
}

#[cfg(test)]
mod tests {
    use myctx_schema_tests::new_database_key;

    use super::*;

    #[test]
    fn a_sensitive_text_is_never_stored_readable() -> anyhow::Result<()> {
        let keys = Keys::from(new_database_key()?.1);
        let record = RecordUuid::now_v7();
        let (readable, sealed) = keys.stored_text(record, true, "DEMO")?;
        let sealed = sealed.context("not encrypted")?;
        assert_eq!(
            (readable, keys.open_text(record, &sealed)?.as_ref().expose()),
            ("", "DEMO")
        );
        assert_eq!(keys.stored_text(record, false, "DEMO")?, ("DEMO", None));

        // Without a key, only ordinary texts can be saved.
        assert!(Keys::default().stored_text(record, true, "DEMO").is_err());
        assert!(Keys::default().stored_text(record, false, "DEMO").is_ok());
        Ok(())
    }
}
