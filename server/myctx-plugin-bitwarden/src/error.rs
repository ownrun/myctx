use myctx_net_guard::ResolveError;

use crate::crypto::CryptoError;
use crate::totp::TotpError;

/// No error quotes an answer of the server or an address with its query, because both can hold secrets.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "the address of the server must be a plain https address, without a user name or query"
    )]
    InvalidAddress,
    #[error("the address must start with https, unless its host is an allowed private host")]
    NotHttps,
    #[error("the email address is not valid")]
    InvalidEmail,
    #[error("this is not the personal API key of an account")]
    InvalidApiKey,
    #[error(transparent)]
    Address(#[from] ResolveError),
    #[error("the connection to the server failed")]
    Connection(#[source] reqwest::Error),
    #[error("the server sent a redirect: use the address that it leads to")]
    Redirect,
    #[error("the server answered with HTTP status {0}")]
    Status(u16),
    #[error("the answer of the server has more than {0} bytes")]
    TooLarge(usize),
    #[error("the vault has more than {0} items")]
    TooManyItems(usize),
    #[error("the server sent an answer that this version cannot read")]
    UnexpectedAnswer,
    #[error("the server refused the API key, or the email address belongs to another account")]
    LoginRefused,
    #[error("the account uses the new encryption of Bitwarden, which is not supported yet")]
    NewEncryption,
    #[error("the account has no key pair: sign in once with an app of Bitwarden")]
    NoKeyPair,
    #[error("the approval expired")]
    Expired,
    #[error("the approval was given for something else")]
    OtherApproval,
    #[error("the saved data is not valid")]
    InvalidSavedData,
    #[error("the item does not exist any more")]
    ItemGone,
    #[error("the item changed since the person was asked")]
    ItemChanged,
    #[error("the item has no such secret, or its organization hides it from this account")]
    NoSuchSecret,
    #[error(
        "the item asks for the master password again, so its secrets are only shown in Bitwarden"
    )]
    Reprompt,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Totp(#[from] TotpError),
    #[error("the work stopped because the server shuts down")]
    Stopped,
}

impl From<reqwest::Error> for Error {
    /// The address can hold the access code of a request, so it is taken out.
    fn from(error: reqwest::Error) -> Self {
        Self::Connection(error.without_url())
    }
}
