//! The secrets of an invite, of a sign-in, of a session in the browser and of approvals.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use myctx_secret::{SecretKey, SecretText};
use myctx_types::TokenHash;
use nutype::nutype;
use sha2::{Digest as _, Sha256};

const WEB_SESSION_TOKEN_PREFIX: &str = "lc_ws_";
const AUTH_TX_TOKEN_PREFIX: &str = "lc_tx_";
const MAX_RETURN_TO_BYTES: usize = 1024;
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
            .filter(|token| token.expose().len() <= MAX_INVITE_TOKEN_BYTES)
            .map(Self::new)
    }

    pub(crate) fn hash(&self) -> TokenHash {
        TokenHash::of(self.as_ref().expose())
    }
}

/// The page of the console that a person sees after the sign-in. Its address can have the token of a draft.
#[nutype(constructor(visibility = private), derive(Debug, Clone, AsRef))]
pub struct ReturnTo(SecretText);

impl ReturnTo {
    /// The start page for everything that is not a path here, so that a link to us cannot lead to another site.
    pub fn sanitize(raw: &str) -> Self {
        let path = raw.trim();
        let is_ours = path.len() <= MAX_RETURN_TO_BYTES
            && path.starts_with('/')
            && !path.starts_with("//")
            && !path.starts_with("/\\")
            && !path.chars().any(char::is_control);
        Self::new(if is_ours { path } else { "/" }.into())
    }
}

/// Makes a [`CsrfToken`]. The database keeps the one of each session.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub struct CsrfSecret(SecretKey<32>);

impl CsrfSecret {
    pub fn generate() -> Self {
        Self::new(SecretKey::generate())
    }

    pub fn token(&self) -> CsrfToken {
        CsrfToken::new(URL_SAFE_NO_PAD.encode(self.as_ref().expose()).into())
    }
}

/// Shows that a request comes from our own page and not from another site.
#[nutype(constructor(visibility = private), derive(Debug, Clone, AsRef, PartialEq))]
pub struct CsrfToken(SecretText);

impl CsrfToken {
    /// What a request sends in a header, a form or a cookie. `None` if it is empty.
    pub fn from_request(value: &str) -> Option<Self> {
        not_empty(value).map(Self::new)
    }
}

/// Ties the approvals of an assistant to its exact token. The database keeps the one of this server.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub(crate) struct ApprovalBindingKey(SecretKey<32>);

fn not_empty(value: &str) -> Option<SecretText> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.into())
}

/// The provider repeats it in the [`OidcIdToken`], which shows that the token belongs to this sign-in.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef, PartialEq))]
pub struct SignInNonce(SecretText);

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

/// Shows the provider that whoever redeems the code also started the sign-in (PKCE, RFC 7636).
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub struct PkceVerifier(SecretText);

impl PkceVerifier {
    /// The hash that the provider gets first, for the method `S256`.
    pub(crate) fn challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.as_ref().expose()))
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};
    use rstest::rstest;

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

    #[rstest]
    #[case::page(" /?draft=secret ", "/?draft=secret")]
    #[case::empty("", "/")]
    #[case::other_site("https://example.com", "/")]
    #[case::other_host("//example.com", "/")]
    #[case::other_host_with_a_backslash("/\\example.com", "/")]
    #[case::line_break("/a\nb", "/")]
    fn a_person_returns_only_to_a_page_of_ours(#[case] raw: &str, #[case] page: &str) {
        let return_to = ReturnTo::sanitize(raw);
        assert_eq!(return_to.as_ref().expose(), page);
        assert_eq!(format!("{return_to:?}"), "ReturnTo([REDACTED])");
    }

    #[test]
    fn a_return_address_has_a_limit() {
        let longest = format!("/{}", "a".repeat(MAX_RETURN_TO_BYTES - 1));
        assert_eq!(ReturnTo::sanitize(&longest).as_ref().expose(), longest);
        let longer = format!("{longest}a");
        assert_eq!(ReturnTo::sanitize(&longer).as_ref().expose(), "/");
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

    #[test]
    fn an_empty_text_is_no_token_against_forged_requests() -> Result<()> {
        assert!(CsrfToken::from_request("").is_none());
        assert!(CsrfToken::from_request("  ").is_none());
        let token = CsrfSecret::generate().token();
        let sent = format!(" {} ", token.as_ref().expose());
        assert_eq!(
            CsrfToken::from_request(&sent).context("our own token")?,
            token
        );
        Ok(())
    }

    #[test]
    fn the_challenge_of_a_verifier_is_the_one_in_rfc_7636() {
        let verifier = PkceVerifier::new("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into());
        assert_eq!(
            verifier.challenge(),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
