use std::fmt;

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::{Hkdf, InvalidLength};
use hmac::{Hmac, Mac as _};
use myctx_secret::{SecretBytes, SecretKey};
use myctx_types::{
    ConnectedAccountEndpoint, ConnectedAccountUuid, MailChangeUuid, RecordText, RecordUuid, UserId,
    VersionUuid,
};
use nutype::nutype;
use sha2::Sha256;

use crate::sealed_value::{ID_BYTES, NONCE_BYTES, SealedValue};

/// In practice this never happens: only a value of more than 200 GB is too long.
#[derive(Debug, thiserror::Error)]
#[error("failed to encrypt the value")]
pub struct SealError;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    #[error("the value was encrypted with data key {value}, but the server has key {server}")]
    OtherKey { value: KeyId, server: KeyId },
    #[error("the encrypted value is damaged or belongs to another place")]
    Damaged,
}

/// The random bytes that a [`DataKey`] is made from. They never leave this crate unsealed.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub(crate) struct KeyBytes(SecretKey<32>);

#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
struct EncryptionKey(SecretKey<32>);

#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
struct NonceKey(SecretKey<32>);

pub(crate) fn derive_key(
    from: &Hkdf<Sha256>,
    purpose: &[u8],
) -> Result<SecretKey<32>, InvalidLength> {
    let mut key = vec![0; 32];
    from.expand(purpose, &mut key)?;
    key.try_into().map_err(|_same_length| InvalidLength)
}

/// Names a data key. It says nothing about the key itself.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeyId([u8; ID_BYTES]);

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}

/// Where a login belongs. Someone who changes the server or the owner of a connected account in the database cannot make
/// myctx send the password there.
#[derive(Debug, Clone, Copy)]
pub struct LoginPlace<'a> {
    pub connected_account: ConnectedAccountUuid,
    pub owner: UserId,
    pub endpoint: &'a ConnectedAccountEndpoint,
    /// What else it is that belongs to the connected account, such as its list of passwords. Missing for the login itself.
    pub part: Option<&'a str>,
}

/// The key for sensitive texts and logins.
///
/// The same text at the same place always gives the same encrypted value, because the nonce comes from the text and
/// a key of its own. So PostgreSQL sees that a save changed nothing, and no random number can be used twice.
pub struct DataKey {
    id: KeyId,
    encryption_key: EncryptionKey,
    nonce_key: NonceKey,
}

impl fmt::Debug for DataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DataKey").field(&self.id).finish()
    }
}

impl DataKey {
    /// Only [`SealedKey`](crate::SealedKey) makes and opens keys.
    pub(crate) fn new(key: &KeyBytes) -> Result<Self, InvalidLength> {
        key.as_ref().expose_to(|key| {
            let derived = Hkdf::<Sha256>::new(None, key);
            let mut id = [0; ID_BYTES];
            // The earlier name of the key. Saved values open only with it.
            derived.expand(b"myctx:database-key:id", &mut id)?;
            Ok(Self {
                id: KeyId(id),
                encryption_key: EncryptionKey::new(derive_key(
                    &derived,
                    b"myctx:database-key:encrypt",
                )?),
                nonce_key: NonceKey::new(derive_key(&derived, b"myctx:database-key:nonce")?),
            })
        })
    }

    pub fn id(&self) -> KeyId {
        self.id
    }

    /// Encrypt the text of a document or the description of a file. All versions of a record share its place.
    pub fn seal_text(
        &self,
        record: RecordUuid,
        text: &RecordText,
    ) -> Result<SealedValue, SealError> {
        self.seal(&text_place(record), text.as_ref().expose().as_bytes())
    }

    pub fn open_text(
        &self,
        record: RecordUuid,
        sealed: &SealedValue,
    ) -> Result<RecordText, OpenError> {
        readable(&self.open(&text_place(record), sealed)?)
    }

    /// Encrypt the description of an upload until the file exists. Its place is not that of a record, so the text of a
    /// record never opens as the description of an upload.
    pub fn seal_upload(
        &self,
        file: VersionUuid,
        description: &RecordText,
    ) -> Result<SealedValue, SealError> {
        self.seal(
            &upload_place(file),
            description.as_ref().expose().as_bytes(),
        )
    }

    pub fn open_upload(
        &self,
        file: VersionUuid,
        sealed: &SealedValue,
    ) -> Result<RecordText, OpenError> {
        readable(&self.open(&upload_place(file), sealed)?)
    }

    /// Encrypt what is needed to move a mail back. The server of its mailbox can change, so it is no part of the place.
    pub fn seal_mail_change(
        &self,
        change: MailChangeUuid,
        mail: &SecretBytes,
    ) -> Result<SealedValue, SealError> {
        self.seal(&mail_change_place(change), mail.expose())
    }

    pub fn open_mail_change(
        &self,
        change: MailChangeUuid,
        sealed: &SealedValue,
    ) -> Result<SecretBytes, OpenError> {
        self.open(&mail_change_place(change), sealed)
    }

    /// Encrypt a login, or another part of a connected account.
    pub fn seal_login(
        &self,
        place: &LoginPlace<'_>,
        login: &SecretBytes,
    ) -> Result<SealedValue, SealError> {
        self.seal(&login_place(place), login.expose())
    }

    pub fn open_login(
        &self,
        place: &LoginPlace<'_>,
        sealed: &SealedValue,
    ) -> Result<SecretBytes, OpenError> {
        self.open(&login_place(place), sealed)
    }

    fn seal(&self, place: &[u8], data: &[u8]) -> Result<SealedValue, SealError> {
        let nonce = self.nonce(place, data)?;
        let encrypted = self
            .encryption_key
            .as_ref()
            .expose_to(|key| {
                XChaCha20Poly1305::new(key.into()).encrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: data,
                        aad: place,
                    },
                )
            })
            .map_err(|_says_nothing| SealError)?;
        SealedValue::from_parts(&self.id.0, &nonce, &encrypted)
            .map_err(|_has_this_format| SealError)
    }

    fn open(&self, place: &[u8], sealed: &SealedValue) -> Result<SecretBytes, OpenError> {
        let (id, nonce, encrypted) = sealed.parts().ok_or(OpenError::Damaged)?;
        if *id != self.id.0 {
            return Err(OpenError::OtherKey {
                value: KeyId(*id),
                server: self.id,
            });
        }
        self.encryption_key
            .as_ref()
            .expose_to(|key| {
                XChaCha20Poly1305::new(key.into()).decrypt(
                    &XNonce::from(*nonce),
                    Payload {
                        msg: encrypted,
                        aad: place,
                    },
                )
            })
            .map(SecretBytes::from)
            .map_err(|_wrong| OpenError::Damaged)
    }

    fn nonce(&self, place: &[u8], data: &[u8]) -> Result<[u8; NONCE_BYTES], SealError> {
        let digest: [u8; 32] = self
            .nonce_key
            .as_ref()
            .expose_to(|key| {
                Hmac::<Sha256>::new_from_slice(key).map(|mac| {
                    mac.chain_update((place.len() as u64).to_be_bytes())
                        .chain_update(place)
                        .chain_update(data)
                        .finalize()
                        .into_bytes()
                        .into()
                })
            })
            .map_err(|_any_length_works| SealError)?;
        // The first 24 bytes.
        let [nonce @ .., _, _, _, _, _, _, _, _] = digest;
        Ok(nonce)
    }
}

fn readable(text: &SecretBytes) -> Result<RecordText, OpenError> {
    std::str::from_utf8(text.expose())
        .ok()
        .and_then(|text| text.parse().ok())
        .ok_or(OpenError::Damaged)
}

fn text_place(record: RecordUuid) -> Vec<u8> {
    format!("myctx:text:{record}").into_bytes()
}

fn upload_place(file: VersionUuid) -> Vec<u8> {
    format!("myctx:upload:{file}").into_bytes()
}

fn mail_change_place(change: MailChangeUuid) -> Vec<u8> {
    format!("myctx:mail-change:{change}").into_bytes()
}

/// Two places never look the same as long as no name of a part has the name of a connector with a colon in it, such as `imap:`,
/// because each address starts with one. `myctx-connector-host` writes the names of the parts.
///
/// The length of the owner is always the same. It stays, because saved logins only open with it.
fn login_place(place: &LoginPlace<'_>) -> Vec<u8> {
    let owner = place.owner.to_string();
    let part = place
        .part
        .map(|part| format!(" {part} "))
        .unwrap_or_default();
    format!(
        "myctx:login:{}:{}:{owner}:{part}{}",
        place.connected_account,
        owner.len(),
        place.endpoint
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use myctx_types::ConnectorKind;

    use super::*;

    fn mailbox() -> ConnectedAccountEndpoint {
        ConnectedAccountEndpoint::of(ConnectorKind::Imap, "imap.example.com:993:implicit")
    }

    fn vault() -> ConnectedAccountEndpoint {
        ConnectedAccountEndpoint::of(ConnectorKind::Bitwarden, "https://vault.example.com")
    }

    fn record(last: char) -> Result<RecordUuid> {
        Ok(RecordUuid::parse(&format!(
            "01a2d000-0000-7000-8000-00000000004{last}"
        ))?)
    }

    fn data_key(byte: u8) -> Result<DataKey> {
        let bytes = KeyBytes::new(vec![byte; 32].try_into()?);
        Ok(DataKey::new(&bytes)?)
    }

    #[test]
    fn a_text_opens_only_with_its_key_at_its_record() -> Result<()> {
        let key = data_key(7)?;
        let sealed = key.seal_text(record('1')?, &"The door code is DEMO-42".parse()?)?;
        assert_eq!(
            key.open_text(record('1')?, &sealed)?.as_ref().expose(),
            "The door code is DEMO-42"
        );
        assert_eq!(
            key.open_text(record('2')?, &sealed),
            Err(OpenError::Damaged)
        );
        let other = data_key(8)?;
        assert_eq!(
            other.open_text(record('1')?, &sealed),
            Err(OpenError::OtherKey {
                value: key.id(),
                server: other.id()
            })
        );
        Ok(())
    }

    #[test]
    fn a_changed_byte_is_noticed_everywhere() -> Result<()> {
        let key = data_key(7)?;
        let sealed = key.seal_text(record('1')?, &"DEMO".parse()?)?;
        (1..sealed.as_bytes().len()).try_for_each(|at| {
            let mut bytes = sealed.as_bytes().to_vec();
            if let Some(byte) = bytes.get_mut(at) {
                *byte ^= 1;
            }
            assert!(
                key.open_text(record('1')?, &SealedValue::try_new(bytes)?)
                    .is_err(),
                "byte {at}"
            );
            Ok(())
        })
    }

    #[test]
    fn the_text_of_a_record_does_not_open_as_an_upload() -> Result<()> {
        let key = data_key(7)?;
        let record = record('1')?;
        let file = VersionUuid::from_non_nil(record.into_uuid())?;
        let text = key.seal_text(record, &"DEMO".parse()?)?;
        let upload = key.seal_upload(file, &"DEMO".parse()?)?;
        assert_eq!(key.open_upload(file, &upload)?.as_ref().expose(), "DEMO");
        assert_eq!(key.open_upload(file, &text), Err(OpenError::Damaged));
        assert_eq!(key.open_text(record, &upload), Err(OpenError::Damaged));
        Ok(())
    }

    #[test]
    fn what_is_no_text_of_a_record_is_damaged() -> Result<()> {
        let key = data_key(7)?;
        let sealed = key.seal(&text_place(record('1')?), b"a\0b")?;
        assert_eq!(
            key.open_text(record('1')?, &sealed),
            Err(OpenError::Damaged)
        );
        Ok(())
    }

    /// PostgreSQL compares encrypted texts of one record to see whether a save changed something.
    #[test]
    fn the_same_text_looks_the_same_only_in_one_record() -> Result<()> {
        let key = data_key(7)?;
        let sealed = key.seal_text(record('1')?, &"DEMO".parse()?)?;
        assert_eq!(key.seal_text(record('1')?, &"DEMO".parse()?)?, sealed);
        assert_ne!(key.seal_text(record('1')?, &"DEMO!".parse()?)?, sealed);
        let elsewhere = key.seal_text(record('2')?, &"DEMO".parse()?)?;
        assert_ne!(
            elsewhere.parts().map(|(.., encrypted)| encrypted),
            sealed.parts().map(|(.., encrypted)| encrypted)
        );
        // PostgreSQL gets the length of the readable text from this.
        assert_eq!(sealed.as_bytes().len(), 4 + SealedValue::EXTRA_BYTES);
        assert_eq!(
            key.seal_text(record('1')?, &"".parse()?)?.as_bytes().len(),
            SealedValue::EXTRA_BYTES
        );
        Ok(())
    }

    #[test]
    fn a_login_opens_only_for_its_connected_account_owner_and_server() -> Result<()> {
        let key = data_key(7)?;
        let place = LoginPlace {
            connected_account: ConnectedAccountUuid::parse("01a2d000-0000-7000-8000-000000000051")?,
            owner: UserId::parse("01a2d000-0000-7000-8000-000000000001")?,
            endpoint: &mailbox(),
            part: None,
        };
        let sealed = key.seal_login(&place, &SecretBytes::from(b"secret".to_vec()))?;
        assert_eq!(key.open_login(&place, &sealed)?.expose(), b"secret");
        [
            LoginPlace {
                connected_account: ConnectedAccountUuid::parse(
                    "01a2d000-0000-7000-8000-000000000052",
                )?,
                ..place
            },
            LoginPlace {
                owner: UserId::parse("01a2d000-0000-7000-8000-000000000002")?,
                ..place
            },
            LoginPlace {
                endpoint: &ConnectedAccountEndpoint::of(
                    ConnectorKind::Imap,
                    "imap.example.org:993:implicit",
                ),
                ..place
            },
        ]
        .iter()
        .for_each(|other| {
            assert!(key.open_login(other, &sealed).is_err(), "{other:?}");
        });
        Ok(())
    }

    /// Stored values must open after every change of this file.
    #[test]
    fn the_format_stays_the_same() -> Result<()> {
        let key = data_key(7)?;
        assert_eq!(key.id().to_string(), "2894b141ad2818b2");
        assert_eq!(
            hex::encode(key.seal_text(record('1')?, &"DEMO".parse()?)?.as_bytes()),
            "022894b141ad2818b2595c2d8ec4553b7f54b8c8caa065776632fcc060c70a15652104d917fa84b487024e6e6c06c701b4bf6fcc72"
        );
        let file = VersionUuid::parse("01a2d000-0000-7000-8000-000000000061")?;
        assert_eq!(
            hex::encode(key.seal_upload(file, &"DEMO".parse()?)?.as_bytes()),
            "022894b141ad2818b2fa0c8acf3b474a5d5a56e47e19296fadc200b0c5a325a8051e4d276d9a955f506e9ffebb016d33cc56570aef"
        );
        let place = LoginPlace {
            connected_account: ConnectedAccountUuid::parse("01a2d000-0000-7000-8000-000000000051")?,
            owner: UserId::parse("01a2d000-0000-7000-8000-000000000001")?,
            endpoint: &mailbox(),
            part: None,
        };
        assert_eq!(
            hex::encode(
                key.seal_login(&place, &SecretBytes::from(b"DEMO".to_vec()))?
                    .as_bytes()
            ),
            "022894b141ad2818b2b4ce9424f9e5191d3b8121d53475f383af17464b7b7b4e303d0fe3e00abcfb7f8a3df5c8eff9d4f87d53b818"
        );
        [
            (
                "password list",
                "022894b141ad2818b2feef62b3f2dbeb499d0644328046a6b2da1150d8f352a49120046ebf0bce3ccc39d35fdfb7e602afd1313c4b",
            ),
            (
                "password sign-in",
                "022894b141ad2818b216acfe921762b8b97b67e37180039f882f83963e001a65be24e753a4409242fcd8fdcd82bf5c556e24345c7b",
            ),
            (
                "password sign-in 01a2d000-0000-7000-8000-000000000071",
                "022894b141ad2818b252c92942c7ee0ee9c2bce5c52f477fa3c28b493d04d4bc62e5962a7df6b2c1328f42136e357e06d2a9101039",
            ),
        ]
        .into_iter()
        .try_for_each(|(part, expected)| {
            let place = LoginPlace {
                endpoint: &vault(),
                part: Some(part),
                ..place
            };
            let sealed = key.seal_login(&place, &SecretBytes::from(b"DEMO".to_vec()))?;
            assert_eq!(hex::encode(sealed.as_bytes()), expected, "{part}");
            Ok(())
        })
    }

    #[test]
    fn a_part_of_a_connected_account_opens_only_as_itself() -> Result<()> {
        let key = data_key(7)?;
        let vault = vault();
        let at = |part| -> Result<LoginPlace<'_>> {
            Ok(LoginPlace {
                connected_account: ConnectedAccountUuid::parse(
                    "01a2d000-0000-7000-8000-000000000051",
                )?,
                owner: UserId::parse("01a2d000-0000-7000-8000-000000000001")?,
                endpoint: &vault,
                part,
            })
        };
        let parts = [
            None,
            Some("password list"),
            Some("password sign-in"),
            Some("password sign-in 01a2d000-0000-7000-8000-000000000071"),
        ];
        parts.into_iter().try_for_each(|part| {
            let sealed = key.seal_login(&at(part)?, &SecretBytes::from(b"DEMO".to_vec()))?;
            parts.into_iter().try_for_each(|other| {
                let opens = key.open_login(&at(other)?, &sealed).is_ok();
                assert_eq!(opens, other == part, "{part:?} as {other:?}");
                Ok(())
            })
        })
    }
}
