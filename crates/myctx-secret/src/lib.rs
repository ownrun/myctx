//! How does a value stay secret?
//!
//! Never knows: What a secret opens, or who asks.
//!
//! [`SecretText`], [`SecretBytes`] and [`SecretKey`] hide themselves in `Debug`, have no `Display` and are wiped when
//! they are dropped. Only [`Secret::expose`] and [`Secret::expose_to`] show what is in them. The second one is for
//! code that gives the secret to another crate: it wipes the copies that this leaves on the stack, as far as it works
//! without `unsafe`. `generate()` makes a random text or key, so that nobody has to do it by hand.
//!
//! Each secret gets a type of its own around one of them, a `nutype` in the crate that it belongs to.

use std::fmt;

#[cfg(not(target_arch = "wasm32"))]
use base64::Engine as _;
#[cfg(not(target_arch = "wasm32"))]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
#[cfg(not(target_arch = "wasm32"))]
use rand::Rng as _;
use secrecy::{ExposeSecret as _, SecretBox};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serializer};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, Zeroizing, zeroize_stack};

/// It cannot be printed:
///
/// ```compile_fail,E0277
/// fn show(password: myctx_secret::SecretText) {
///     println!("{password}"); // Expected error: nobody can print a secret.
/// }
/// ```
///
/// Nor does it get into JSON by accident:
///
/// ```compile_fail,E0277
/// fn save(password: myctx_secret::SecretText) {
///     serde_json::to_string(&password); // Expected error: a secret does not get into JSON.
/// }
/// ```
pub struct Secret<T: Zeroize + ?Sized>(SecretBox<T>);

/// Such as a token or a password.
pub type SecretText = Secret<str>;

/// Such as a login that is saved as JSON.
pub type SecretBytes = Secret<[u8]>;

/// Such as a key for encryption, or the random bytes that a token is made of. It cannot be cloned: pass a reference, or share it in an `Arc`.
///
/// ```compile_fail,E0599
/// fn copy(key: myctx_secret::SecretKey<32>) {
///     key.clone(); // Expected error: nobody can clone a key.
/// }
/// ```
pub type SecretKey<const N: usize> = Secret<[u8; N]>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the key must have {expected} bytes, not {found}")]
pub struct KeyLengthError {
    pub expected: usize,
    pub found: usize,
}

impl<T: Zeroize + ?Sized> Secret<T> {
    /// To compare or send it, for example. Nobody wipes a copy that the caller makes.
    pub fn expose(&self) -> &T {
        self.0.expose_secret()
    }

    /// Gives the secret to code that passes it to another crate, such as a parser or a cipher. A move in Rust can leave
    /// a copy on the stack, so this wipes the part of it that `work` used.
    ///
    /// Everything with the secret in it must be made and dropped in `work`. If the result has it too, it must wipe
    /// itself and hold it on the heap, such as a [`SecretKey`].
    ///
    /// It is no guarantee. The compiler decides where copies are, 16 KiB is only more than we have measured, and a panic
    /// skips the wipe.
    pub fn expose_to<R>(&self, work: impl FnOnce(&T) -> R) -> R {
        /// Asks not to be inlined, so that [`zeroize_stack`] gets the same part of the stack.
        #[inline(never)]
        fn run<T: ?Sized, R>(secret: &T, work: impl FnOnce(&T) -> R) -> R {
            work(secret)
        }
        let result = run(self.expose(), work);
        zeroize_stack::<{ 16 * 1024 }>();
        result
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

/// The browser makes no tokens and no keys, so its build needs no random numbers.
#[cfg(not(target_arch = "wasm32"))]
impl SecretText {
    /// 32 random bytes as 43 characters that need no escape in an address, a header or a page.
    pub fn generate() -> Self {
        Self::generate_with_prefix("")
    }

    pub fn generate_with_prefix(prefix: &str) -> Self {
        // It has room for all of it. If it had to grow, it could leave an unwiped copy behind.
        let mut text = String::with_capacity(prefix.len() + 43);
        text.push_str(prefix);
        SecretKey::<32>::generate().expose_to(|key| URL_SAFE_NO_PAD.encode_string(key, &mut text));
        text.into()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<const N: usize> SecretKey<N> {
    pub fn generate() -> Self {
        // Filled in its final place, so that no copy is left on the stack.
        let mut key = Box::new([0; N]);
        rand::rng().fill_bytes(key.as_mut_slice());
        Self(SecretBox::new(key))
    }
}

/// Copies the bytes and wipes the old ones, also if their length is wrong.
impl<const N: usize> TryFrom<Vec<u8>> for SecretKey<N> {
    type Error = KeyLengthError;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() != N {
            return Err(KeyLengthError {
                expected: N,
                found: bytes.len(),
            });
        }
        // Copied straight to its final place, so that no copy is left on the stack.
        let mut key = Box::new([0; N]);
        key.copy_from_slice(&bytes);
        Ok(Self(SecretBox::new(key)))
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // With `deserialize_string`, `serde` makes its own error for a value in a nested table.
        deserializer.deserialize_any(TextVisitor)
    }
}

/// `serde` repeats a number or `true` in its error, and that can be a password without quotes.
struct TextVisitor;

impl TextVisitor {
    fn refuse<T, E: de::Error>() -> Result<T, E> {
        Err(E::custom("a secret must be a text in quotes"))
    }
}

impl Visitor<'_> for TextVisitor {
    type Value = SecretText;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a text in quotes")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<SecretText, E> {
        Ok(text.into())
    }

    fn visit_string<E: de::Error>(self, text: String) -> Result<SecretText, E> {
        Ok(text.into())
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<SecretText, E> {
        Self::refuse()
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<SecretText, E> {
        Self::refuse()
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<SecretText, E> {
        Self::refuse()
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<SecretText, E> {
        Self::refuse()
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

/// The same for a field that can be missing.
pub fn expose_option_in_json<S: Serializer>(
    secret: &Option<impl AsRef<SecretText>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match secret {
        Some(secret) => expose_in_json(secret, serializer),
        None => serializer.serialize_none(),
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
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
        #[serde(serialize_with = "expose_option_in_json")]
        old_password: Option<Password>,
    }

    #[test]
    fn a_login_hides_its_password_but_can_be_sent() -> anyhow::Result<()> {
        let json = r#"{"username":"alice","password":"horse battery","old_password":"staple"}"#;
        let login: Login = serde_json::from_str(json)?;
        assert_eq!(
            format!("{login:?}"),
            r#"Login { username: "alice", password: Password([REDACTED]), old_password: Some(Password([REDACTED])) }"#
        );
        assert_eq!(login.password.as_ref().expose(), "horse battery");
        assert_eq!(serde_json::to_string(&login)?, json);
        assert_eq!(login.clone(), login);

        let digits = json.replace(r#""staple""#, "7341");
        let refused = serde_json::from_str::<Login>(&digits).err();
        let shown = refused.context("a number was accepted")?.to_string();
        assert!(
            shown.contains("in quotes") && !shown.contains("7341"),
            "{shown}"
        );

        let json = json.replace(r#""staple""#, "null");
        let login: Login = serde_json::from_str(&json)?;
        assert_eq!(serde_json::to_string(&login)?, json);
        Ok(())
    }

    #[test]
    fn bytes_and_keys_hide_themselves() -> anyhow::Result<()> {
        let bytes = SecretBytes::from(vec![42; 3]);
        let key = SecretKey::<64>::try_from(vec![42; 64])?;
        assert_eq!(format!("{bytes:?} {key:?}"), "[REDACTED] [REDACTED]");
        assert_eq!(bytes.expose(), [42; 3]);
        assert_eq!(bytes.expose_to(<[u8]>::len), 3);
        assert_eq!(bytes.clone(), bytes);
        assert_eq!(key.expose(), &[42; 64]);
        Ok(())
    }

    #[test]
    fn every_new_key_is_another_one() {
        let key = SecretKey::<32>::generate();
        assert_ne!(key.expose(), &[0; 32]);
        assert_ne!(key, SecretKey::generate());
    }

    #[test]
    fn every_new_text_is_another_one() {
        let text = SecretText::generate_with_prefix("lc_");
        assert!(text.expose().starts_with("lc_"));
        assert_eq!(text.expose().len(), 3 + 43);
        assert_ne!(text, SecretText::generate_with_prefix("lc_"));
        assert_eq!(SecretText::generate().expose().len(), 43);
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

    #[rstest]
    #[case::same("abc", true)]
    #[case::other("abd", false)]
    #[case::shorter("ab", false)]
    #[case::empty("", false)]
    fn secrets_are_compared(#[case] other: &str, #[case] same: bool) {
        assert_eq!(SecretText::from("abc") == SecretText::from(other), same);
    }
}
