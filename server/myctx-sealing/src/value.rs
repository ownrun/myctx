use std::fmt;

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use myctx_types::{PluginUuid, RecordUuid, SealedValue, VersionUuid};
use sha2::Sha256;
use zeroize::Zeroizing;

const ID_BYTES: usize = 8;
const NONCE_BYTES: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("the value was encrypted with database key {value}, but the server has key {server}")]
    OtherKey { value: KeyId, server: KeyId },
    #[error("the encrypted value is damaged or belongs to another place")]
    Damaged,
    #[error("the value is too long to encrypt")]
    TooLong,
}

/// Names a database key. It says nothing about the key itself.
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

/// Where a login belongs. Someone who changes the server or the owner of a plugin in the database cannot make
/// myctx send the password there.
#[derive(Debug, Clone, Copy)]
pub struct LoginPlace<'a> {
    pub plugin: PluginUuid,
    pub owner: &'a str,
    pub endpoint: &'a str,
}

/// The key for sensitive texts and logins.
///
/// The same text at the same place always gives the same encrypted value, because the nonce comes from the text and
/// a key of its own. So PostgreSQL sees that a save changed nothing, and no random number can be used twice.
pub struct DatabaseKey {
    id: KeyId,
    cipher: XChaCha20Poly1305,
    nonce_key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for DatabaseKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DatabaseKey").field(&self.id).finish()
    }
}

impl DatabaseKey {
    /// [`SealedKey`](crate::SealedKey) makes and opens keys. Tests can take any bytes.
    pub fn new(key: &[u8; 32]) -> Result<Self, KeyError> {
        let derived = Hkdf::<Sha256>::new(None, key);
        let mut id = [0; ID_BYTES];
        let mut encrypt = Zeroizing::new([0; 32]);
        let mut nonce_key = Zeroizing::new([0; 32]);
        derived
            .expand(b"myctx:database-key:id", &mut id)
            .and_then(|()| derived.expand(b"myctx:database-key:encrypt", encrypt.as_mut_slice()))
            .and_then(|()| derived.expand(b"myctx:database-key:nonce", nonce_key.as_mut_slice()))
            .map_err(|_too_long| KeyError::TooLong)?;
        Ok(Self {
            id: KeyId(id),
            cipher: XChaCha20Poly1305::new(&(*encrypt).into()),
            nonce_key,
        })
    }

    pub fn id(&self) -> KeyId {
        self.id
    }

    /// Encrypt the text of a document or the description of a file. All versions of a record share its place.
    pub fn seal_text(&self, record: RecordUuid, text: &str) -> Result<SealedValue, KeyError> {
        self.seal(&text_place(record), text.as_bytes())
    }

    pub fn open_text(&self, record: RecordUuid, sealed: &SealedValue) -> Result<String, KeyError> {
        readable(&self.open(&text_place(record), sealed)?)
    }

    /// Encrypt the description of an upload until the file exists. Its place is not that of a record, so the text of a
    /// record never opens as the description of an upload.
    pub fn seal_upload(
        &self,
        file: VersionUuid,
        description: &str,
    ) -> Result<SealedValue, KeyError> {
        self.seal(&upload_place(file), description.as_bytes())
    }

    pub fn open_upload(&self, file: VersionUuid, sealed: &SealedValue) -> Result<String, KeyError> {
        readable(&self.open(&upload_place(file), sealed)?)
    }

    pub fn seal_login(
        &self,
        place: &LoginPlace<'_>,
        login: &[u8],
    ) -> Result<SealedValue, KeyError> {
        self.seal(&login_place(place), login)
    }

    pub fn open_login(
        &self,
        place: &LoginPlace<'_>,
        sealed: &SealedValue,
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        self.open(&login_place(place), sealed)
    }

    /// One byte for the format, the ID of the key, the nonce and the encrypted bytes.
    fn seal(&self, place: &[u8], data: &[u8]) -> Result<SealedValue, KeyError> {
        let nonce = self.nonce(place, data)?;
        let encrypted = self
            .cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: data,
                    aad: place,
                },
            )
            .map_err(|_too_long| KeyError::TooLong)?;
        SealedValue::try_new([&[SealedValue::FORMAT], &self.id.0[..], &nonce, &encrypted].concat())
            .map_err(|_no_value| KeyError::Damaged)
    }

    fn open(&self, place: &[u8], sealed: &SealedValue) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let damaged = || KeyError::Damaged;
        let (_format, rest) = sealed.as_bytes().split_first().ok_or_else(damaged)?;
        let (id, rest) = rest.split_first_chunk::<ID_BYTES>().ok_or_else(damaged)?;
        let (nonce, encrypted) = rest
            .split_first_chunk::<NONCE_BYTES>()
            .ok_or_else(damaged)?;
        if *id != self.id.0 {
            return Err(KeyError::OtherKey {
                value: KeyId(*id),
                server: self.id,
            });
        }
        self.cipher
            .decrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: encrypted,
                    aad: place,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_wrong| KeyError::Damaged)
    }

    fn nonce(&self, place: &[u8], data: &[u8]) -> Result<[u8; NONCE_BYTES], KeyError> {
        let place_bytes = u64::try_from(place.len()).map_err(|_too_long| KeyError::TooLong)?;
        let digest: [u8; 32] = Hmac::<Sha256>::new_from_slice(self.nonce_key.as_slice())
            .map_err(|_length| KeyError::TooLong)?
            .chain_update(place_bytes.to_be_bytes())
            .chain_update(place)
            .chain_update(data)
            .finalize()
            .into_bytes()
            .into();
        digest
            .first_chunk::<NONCE_BYTES>()
            .copied()
            .ok_or(KeyError::Damaged)
    }
}

fn readable(text: &[u8]) -> Result<String, KeyError> {
    std::str::from_utf8(text)
        .map(str::to_owned)
        .map_err(|_not_text| KeyError::Damaged)
}

fn text_place(record: RecordUuid) -> Vec<u8> {
    format!("myctx:text:{record}").into_bytes()
}

fn upload_place(file: VersionUuid) -> Vec<u8> {
    format!("myctx:upload:{file}").into_bytes()
}

/// Two places never look the same, because the owner comes with its length and the endpoint is last.
fn login_place(place: &LoginPlace<'_>) -> Vec<u8> {
    format!(
        "myctx:login:{}:{}:{}:{}",
        place.plugin,
        place.owner.len(),
        place.owner,
        place.endpoint
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::*;

    fn record(last: char) -> Result<RecordUuid> {
        Ok(RecordUuid::parse(&format!(
            "01a2d000-0000-7000-8000-00000000004{last}"
        ))?)
    }

    #[test]
    fn a_text_opens_only_with_its_key_at_its_record() -> Result<()> {
        let key = DatabaseKey::new(&[7; 32])?;
        let sealed = key.seal_text(record('1')?, "The door code is DEMO-42")?;
        assert_eq!(
            key.open_text(record('1')?, &sealed)?,
            "The door code is DEMO-42"
        );
        assert_eq!(key.open_text(record('2')?, &sealed), Err(KeyError::Damaged));
        let other = DatabaseKey::new(&[8; 32])?;
        assert_eq!(
            other.open_text(record('1')?, &sealed),
            Err(KeyError::OtherKey {
                value: key.id(),
                server: other.id()
            })
        );
        Ok(())
    }

    #[test]
    fn a_changed_byte_is_noticed_everywhere() -> Result<()> {
        let key = DatabaseKey::new(&[7; 32])?;
        let sealed = key.seal_text(record('1')?, "DEMO")?;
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
        let key = DatabaseKey::new(&[7; 32])?;
        let record = record('1')?;
        let file = VersionUuid::from_non_nil(record.into_uuid())?;
        let text = key.seal_text(record, "DEMO")?;
        let upload = key.seal_upload(file, "DEMO")?;
        assert_eq!(key.open_upload(file, &upload)?, "DEMO");
        assert_eq!(key.open_upload(file, &text), Err(KeyError::Damaged));
        assert_eq!(key.open_text(record, &upload), Err(KeyError::Damaged));
        Ok(())
    }

    /// PostgreSQL compares encrypted texts of one record to see whether a save changed something.
    #[test]
    fn the_same_text_looks_the_same_only_in_one_record() -> Result<()> {
        let key = DatabaseKey::new(&[7; 32])?;
        let sealed = key.seal_text(record('1')?, "DEMO")?;
        assert_eq!(key.seal_text(record('1')?, "DEMO")?, sealed);
        assert_ne!(key.seal_text(record('1')?, "DEMO!")?, sealed);
        assert_ne!(
            key.seal_text(record('2')?, "DEMO")?.as_bytes()[33..],
            sealed.as_bytes()[33..]
        );
        // PostgreSQL gets the length of the readable text from this.
        assert_eq!(sealed.as_bytes().len(), 4 + SealedValue::EXTRA_BYTES);
        assert_eq!(
            key.seal_text(record('1')?, "")?.as_bytes().len(),
            SealedValue::EXTRA_BYTES
        );
        Ok(())
    }

    #[test]
    fn a_login_opens_only_for_its_plugin_owner_and_server() -> Result<()> {
        let key = DatabaseKey::new(&[7; 32])?;
        let place = LoginPlace {
            plugin: PluginUuid::parse("01a2d000-0000-7000-8000-000000000051")?,
            owner: "alice",
            endpoint: "imap.example.com:993",
        };
        let sealed = key.seal_login(&place, b"secret")?;
        assert_eq!(key.open_login(&place, &sealed)?.as_slice(), b"secret");
        [
            LoginPlace {
                plugin: PluginUuid::parse("01a2d000-0000-7000-8000-000000000052")?,
                ..place
            },
            LoginPlace {
                owner: "bob",
                ..place
            },
            LoginPlace {
                endpoint: "imap.example.org:993",
                ..place
            },
            // The same characters, cut at another point.
            LoginPlace {
                owner: "alice:imap.example.com",
                endpoint: "993",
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
        let key = DatabaseKey::new(&[7; 32])?;
        assert_eq!(key.id().to_string(), "2894b141ad2818b2");
        assert_eq!(
            hex::encode(key.seal_text(record('1')?, "DEMO")?.as_bytes()),
            "022894b141ad2818b2595c2d8ec4553b7f54b8c8caa065776632fcc060c70a15652104d917fa84b487024e6e6c06c701b4bf6fcc72"
        );
        let file = VersionUuid::parse("01a2d000-0000-7000-8000-000000000061")?;
        assert_eq!(
            hex::encode(key.seal_upload(file, "DEMO")?.as_bytes()),
            "022894b141ad2818b2fa0c8acf3b474a5d5a56e47e19296fadc200b0c5a325a8051e4d276d9a955f506e9ffebb016d33cc56570aef"
        );
        let place = LoginPlace {
            plugin: PluginUuid::parse("01a2d000-0000-7000-8000-000000000051")?,
            owner: "01a2d000-0000-7000-8000-000000000001",
            endpoint: "imap:imap.example.com:993:implicit",
        };
        assert_eq!(
            hex::encode(key.seal_login(&place, b"DEMO")?.as_bytes()),
            "022894b141ad2818b2b4ce9424f9e5191d3b8121d53475f383af17464b7b7b4e303d0fe3e00abcfb7f8a3df5c8eff9d4f87d53b818"
        );
        Ok(())
    }
}
