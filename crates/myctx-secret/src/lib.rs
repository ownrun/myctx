//! How does a value stay secret?
//!
//! Never knows: What a secret opens, or who asks.
//!
//! [`SecretText`], [`SecretBytes`] and [`SecretKey`] hide themselves in `Debug`, have no `Display` and are wiped when
//! they are dropped. Only [`Secret::expose`] shows what is in them, and nobody wipes a copy that the caller makes of
//! that.
//!
//! Each secret gets a type of its own around one of them, a `nutype` in the crate that it belongs to.

use std::fmt;

use secrecy::{ExposeSecret as _, ExposeSecretMut as _, SecretBox};
use serde::{Deserialize, Deserializer, Serializer};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroize;

pub struct Secret<T: Zeroize + ?Sized>(SecretBox<T>);

/// Such as a token or a password.
pub type SecretText = Secret<str>;

/// Such as a login that is saved as JSON.
pub type SecretBytes = Secret<[u8]>;

/// A key for encryption. It cannot be cloned: pass a reference, or share it in an `Arc`.
pub type SecretKey<const N: usize> = Secret<[u8; N]>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the key must have {expected} bytes, not {found}")]
pub struct KeyLengthError {
    pub expected: usize,
    pub found: usize,
}

impl<T: Zeroize + ?Sized> Secret<T> {
    pub fn expose(&self) -> &T {
        self.0.expose_secret()
    }
}

impl<const N: usize> SecretKey<N> {
    /// `fill` writes the key into its final place, so that no copy is left elsewhere. It must write all `N` bytes:
    /// those that it leaves out stay 0, and nobody notices.
    pub fn filled_by<E>(fill: impl FnOnce(&mut [u8; N]) -> Result<(), E>) -> Result<Self, E> {
        let mut key = SecretBox::new(Box::new([0; N]));
        fill(key.expose_secret_mut())?;
        Ok(Self(key))
    }
}

impl<T: Zeroize + ?Sized> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Takes the same time for every wrong secret of the same length.
impl<T: Zeroize + AsRef<[u8]> + ?Sized> PartialEq for Secret<T> {
    fn eq(&self, other: &Self) -> bool {
        self.expose().as_ref().ct_eq(other.expose().as_ref()).into()
    }
}

impl<T: Zeroize + AsRef<[u8]> + ?Sized> Eq for Secret<T> {}

impl Clone for SecretText {
    fn clone(&self) -> Self {
        self.expose().into()
    }
}

impl Clone for SecretBytes {
    fn clone(&self) -> Self {
        self.expose().into()
    }
}

impl From<&str> for SecretText {
    fn from(text: &str) -> Self {
        Self(SecretBox::new(text.into()))
    }
}

/// Copies the text and wipes the old one. To move it could leave a copy behind, if it had room for more.
impl From<String> for SecretText {
    fn from(mut text: String) -> Self {
        let secret = text.as_str().into();
        text.zeroize();
        secret
    }
}

impl From<&[u8]> for SecretBytes {
    fn from(bytes: &[u8]) -> Self {
        Self(SecretBox::new(bytes.into()))
    }
}

/// Copies the bytes and wipes the old ones, as for a text.
impl From<Vec<u8>> for SecretBytes {
    fn from(mut bytes: Vec<u8>) -> Self {
        let secret = bytes.as_slice().into();
        bytes.zeroize();
        secret
    }
}

impl<const N: usize> TryFrom<&[u8]> for SecretKey<N> {
    type Error = KeyLengthError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::filled_by(|key| {
            if bytes.len() != N {
                return Err(KeyLengthError {
                    expected: N,
                    found: bytes.len(),
                });
            }
            key.copy_from_slice(bytes);
            Ok(())
        })
    }
}

/// Copies the bytes and wipes the old ones, also if their length is wrong.
impl<const N: usize> TryFrom<Vec<u8>> for SecretKey<N> {
    type Error = KeyLengthError;

    fn try_from(mut bytes: Vec<u8>) -> Result<Self, Self::Error> {
        let key = Self::try_from(bytes.as_slice());
        bytes.zeroize();
        key
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::from)
    }
}

/// Writes the secret as it is. A secret has no `Serialize`, so a field that may leave the program says so with
/// `#[serde(serialize_with = "myctx_secret::expose_in_json")]`.
pub fn expose_in_json<S: Serializer>(
    secret: &impl AsRef<SecretText>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(secret.as_ref().expose())
}

#[cfg(test)]
mod tests {
    use nutype::nutype;
    use rstest::rstest;
    use serde::Serialize;

    use super::*;

    #[nutype(derive(Debug, Clone, AsRef, Deserialize, PartialEq))]
    struct Password(SecretText);

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Login {
        username: String,
        #[serde(serialize_with = "expose_in_json")]
        password: Password,
    }

    #[test]
    fn a_login_hides_its_password_but_can_be_sent() -> anyhow::Result<()> {
        let json = r#"{"username":"alice","password":"horse battery"}"#;
        let login: Login = serde_json::from_str(json)?;
        assert_eq!(
            format!("{login:?}"),
            r#"Login { username: "alice", password: Password([REDACTED]) }"#
        );
        assert_eq!(login.password.as_ref().expose(), "horse battery");
        assert_eq!(serde_json::to_string(&login)?, json);
        assert_eq!(login.clone(), login);
        Ok(())
    }

    #[test]
    fn bytes_and_keys_hide_themselves() -> anyhow::Result<()> {
        let bytes = SecretBytes::from(vec![42; 3]);
        let key = SecretKey::<64>::try_from([42; 64].as_slice())?;
        assert_eq!(format!("{bytes:?} {key:?}"), "[REDACTED] [REDACTED]");
        assert_eq!(bytes.expose(), [42; 3]);
        assert_eq!(bytes.clone(), bytes);
        assert_eq!(key.expose(), &[42; 64]);
        Ok(())
    }

    #[rstest]
    #[case::short(16)]
    #[case::long(33)]
    fn a_key_with_a_wrong_length_is_refused(#[case] found: usize) {
        let expected = KeyLengthError {
            expected: 32,
            found,
        };
        assert_eq!(SecretKey::<32>::try_from(vec![1; found]), Err(expected));
    }

    #[test]
    fn a_key_that_was_not_filled_does_not_exist() {
        let half = SecretKey::<32>::filled_by(|key| {
            key[0] = 1;
            Err("no more random bytes")
        });
        assert_eq!(half, Err("no more random bytes"));
    }

    #[rstest]
    #[case::same("abc", true)]
    #[case::other("abd", false)]
    #[case::shorter("ab", false)]
    #[case::empty("", false)]
    fn secrets_are_compared(#[case] other: &str, #[case] same: bool) {
        assert_eq!(SecretText::from("abc") == SecretText::from(other), same);
    }
}
