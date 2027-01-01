//! What does the OpenID Connect provider say, and is it true?
//!
//! Never knows: People, sessions, rights, the database, or what happens after a sign-in.
//!
//! A [`Provider`] is the service where people sign in, and which signs the tokens of assistants. An ID token says who
//! signed in, an access token lets an assistant ask for something, and a logout token ends sessions. Each of them counts
//! only after the function of [`Provider`] for it has checked the signature, the issuer and for whom it was made. Who
//! that person is here and what they may do is for the caller to find out.
//!
//! Some steps are left to the caller, because they need a memory or the browser:
//!
//! - The `state` of a sign-in belongs to one browser and counts once.
//! - If the browser brings an `iss` back, it must be the issuer of this provider.
//! - A provider can ignore `max_age`. Whoever needs a fresh sign-in must check `auth_time`.
//! - A logout token with a `jti` that was seen before is refused. Each `jti` must be remembered for longer than
//!   [`Provider::verify_logout_token`] accepts the token.
//!
//! It uses the network, to ask that one provider. It follows no redirect, and reads no large answer. It logs only when a
//! provider cannot be discovered, because whoever asks next gets only a short answer until the next try. No error has a
//! token or a secret.

mod jwk;
mod options;
mod provider;
mod request;
mod sign_in;
#[cfg(test)]
mod test_support;
mod token;

pub use options::{
    ClientAuthMethod, ClientOptions, ClientSecret, IntrospectionOptions, IntrospectionSecret,
};
pub use provider::{Discovery, ProbeSummary, Provider, probe};
pub use sign_in::{AuthorizeRequest, CodeToRedeem, RedeemError, SignInCode};
pub use token::{AccessTokenClaims, CLOCK_SKEW, IdTokenClaims, LogoutClaims, VerifyError};
