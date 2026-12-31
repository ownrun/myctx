//! Secrets that a browser or a provider sends us. The database has at most their hash, but it keeps the secret that the
//! [`CsrfToken`] of a session is made from.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use myctx_database::auth::sessions::CsrfSecret;
use myctx_secret::SecretText;
use myctx_types::TokenHash;
use nutype::nutype;

const WEB_SESSION_TOKEN_PREFIX: &str = "lc_ws_";
const AUTH_TX_TOKEN_PREFIX: &str = "lc_tx_";
const MAX_INVITE_TOKEN_BYTES: usize = 256;

/// Whoever has it is signed in. Only the browser keeps it, in a cookie. The database has its hash.
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
pub struct SessionToken(SecretText);

impl SessionToken {
    pub fn generate() -> Self {
        Self::new(SecretText::generate_with_prefix(WEB_SESSION_TOKEN_PREFIX))
    }

    /// `None` if the cookie cannot be one of ours.
    pub fn from_cookie(value: &str) -> Option<Self> {
        with_prefix(WEB_SESSION_TOKEN_PREFIX, value).map(Self::new)
    }

    pub fn hash(&self) -> TokenHash {
        TokenHash::of(self.as_ref().expose())
    }
}

/// Shows that a request comes from our own page and not from another site.
#[nutype(constructor(visibility = private), derive(Debug, Clone, AsRef, PartialEq))]
pub struct CsrfToken(SecretText);

impl CsrfToken {
    /// For a page that has no session yet.
    pub fn generate() -> Self {
        Self::of(&CsrfSecret::generate())
    }

    pub(crate) fn of(secret: &CsrfSecret) -> Self {
        Self::new(URL_SAFE_NO_PAD.encode(secret.as_ref().expose()).into())
    }

    /// What a request sends in a header, a form or a cookie. `None` if it is empty.
    pub fn from_request(value: &str) -> Option<Self> {
        not_empty(value).map(|value| Self::new(value.into()))
    }
}

fn not_empty(value: &str) -> Option<&str> {
    Some(value.trim()).filter(|value| !value.is_empty())
}

/// Ties a sign-in to the browser that started it. That browser keeps it in a cookie, and the database has its hash.
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
pub struct AuthTxToken(SecretText);

impl AuthTxToken {
    pub(crate) fn generate() -> Self {
        Self::new(SecretText::generate_with_prefix(AUTH_TX_TOKEN_PREFIX))
    }

    /// `None` if the cookie cannot be one of ours.
    pub fn from_cookie(value: &str) -> Option<Self> {
        with_prefix(AUTH_TX_TOKEN_PREFIX, value).map(Self::new)
    }

    pub(crate) fn hash(&self) -> TokenHash {
        TokenHash::of(self.as_ref().expose())
    }
}

fn with_prefix(prefix: &str, value: &str) -> Option<SecretText> {
    let value = value.trim();
    value.starts_with(prefix).then(|| value.into())
}

/// The part of an invite link that lets the first one who opens it sign in as the invited person. The database has its
/// hash.
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
pub struct InviteToken(SecretText);

impl InviteToken {
    /// What a request sends in the address or in a form. `None` if it is empty or much longer than one of ours, so that
    /// we do not even look for it.
    pub fn from_request(value: &str) -> Option<Self> {
        not_empty(value)
            .filter(|value| value.len() <= MAX_INVITE_TOKEN_BYTES)
            .map(|value| Self::new(value.into()))
    }

    pub(crate) fn hash(&self) -> TokenHash {
        TokenHash::of(self.as_ref().expose())
    }
}

/// The provider sends it back with the browser, which shows that the answer belongs to this sign-in. The database has
/// its hash.
#[nutype(constructor(visibility = private), derive(Debug, AsRef, Deserialize))]
pub struct OidcState(SecretText);

impl OidcState {
    pub(crate) fn generate() -> Self {
        Self::new(SecretText::generate())
    }

    pub(crate) fn hash(&self) -> TokenHash {
        TokenHash::of(self.as_ref().expose())
    }
}

/// What the browser brings back from the provider. We redeem it there for an [`OidcIdToken`].
#[nutype(constructor(visibility = private), derive(Debug, AsRef, Deserialize))]
pub struct OidcCode(SecretText);

/// Says who signed in, with the signature of the provider.
#[nutype(constructor(visibility = private), derive(Debug, AsRef, Deserialize))]
pub struct OidcIdToken(SecretText);

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};

    use super::*;

    #[test]
    fn a_session_token_shows_nothing_and_comes_back_from_the_cookie() -> Result<()> {
        let token = SessionToken::generate();
        let text = token.as_ref().expose();
        assert!(!format!("{token:?}").contains(text));
        let cookie = SessionToken::from_cookie(&format!(" {text} ")).context("our own cookie")?;
        assert_eq!(cookie.hash(), token.hash());
        assert_ne!(SessionToken::generate().hash(), token.hash());
        assert!(SessionToken::from_cookie("lc_tx_other").is_none());
        Ok(())
    }

    #[test]
    fn an_empty_text_is_no_token_against_forged_requests() -> Result<()> {
        assert!(CsrfToken::from_request("").is_none());
        assert!(CsrfToken::from_request("  ").is_none());
        let token = CsrfToken::generate();
        let sent = format!(" {} ", token.as_ref().expose());
        assert_eq!(
            CsrfToken::from_request(&sent).context("our own token")?,
            token
        );
        Ok(())
    }

    #[test]
    fn the_token_of_a_sign_in_is_not_one_of_a_session() -> Result<()> {
        let token = AuthTxToken::generate();
        let text = token.as_ref().expose();
        assert!(!format!("{token:?}").contains(text));
        let cookie = AuthTxToken::from_cookie(text).context("our own cookie")?;
        assert_eq!(cookie.hash(), token.hash());
        assert!(SessionToken::from_cookie(text).is_none());
        assert!(AuthTxToken::from_cookie(SessionToken::generate().as_ref().expose()).is_none());
        Ok(())
    }

    #[test]
    fn an_empty_or_too_long_text_is_no_token_of_an_invite() -> Result<()> {
        assert!(InviteToken::from_request("  ").is_none());
        let longest = "a".repeat(MAX_INVITE_TOKEN_BYTES);
        assert!(InviteToken::from_request(&format!(" {longest} ")).is_some());
        assert!(InviteToken::from_request(&format!("{longest}a")).is_none());
        let token = InviteToken::from_request(" abc ").context("a token")?;
        assert_eq!(token.hash(), TokenHash::of("abc"));
        Ok(())
    }
}
