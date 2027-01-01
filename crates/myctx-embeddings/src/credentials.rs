//! How a provider knows who asks.

use myctx_secret::SecretText;
use nutype::nutype;
use reqwest::header::{HeaderValue, InvalidHeaderValue};

/// It goes out in a header.
#[nutype(
    validate(with = check_token, error = EmbeddingTokenError),
    derive(Debug, Clone, AsRef)
)]
pub struct EmbeddingToken(SecretText);

#[derive(Debug, thiserror::Error)]
pub enum EmbeddingTokenError {
    #[error("it is empty")]
    Empty,
    #[error("it has white space at the start or the end")]
    OuterSpace,
    #[error("it has a character that cannot be sent, such as a line break")]
    NotForAHeader(#[from] InvalidHeaderValue),
}

fn check_token(token: &SecretText) -> Result<(), EmbeddingTokenError> {
    if token.expose().is_empty() {
        return Err(EmbeddingTokenError::Empty);
    }
    if token.expose().trim() != token.expose() {
        return Err(EmbeddingTokenError::OuterSpace);
    }
    HeaderValue::from_str(token.expose())?;
    Ok(())
}

/// It is part of the address of Workers AI. It opens nothing, but it should not be in a log.
#[nutype(
    validate(with = check_account_id, error = NotAnAccountId),
    derive(Debug, Clone, AsRef)
)]
pub struct CloudflareAccountId(SecretText);

#[derive(Debug, thiserror::Error)]
#[error("must have 32 characters, each 0 to 9 or a to f")]
pub struct NotAnAccountId;

fn check_account_id(id: &SecretText) -> Result<(), NotAnAccountId> {
    let id = id.expose();
    if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(NotAnAccountId)
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("DEMO-token", true)]
    #[case("", false)]
    #[case("  ", false)]
    #[case("DEMO-token ", false)]
    #[case("DEMO-token\nDEMO-other", false)]
    #[case("DEMO-tok\u{e9}n", false)]
    fn a_token_fits_into_a_header(#[case] token: &str, #[case] valid: bool) {
        assert_eq!(EmbeddingToken::try_new(token.into()).is_ok(), valid);
    }

    #[rstest]
    #[case("0123456789abcdefABCDEF0123456789", true)]
    #[case("0123456789abcdefABCDEF012345678", false)]
    #[case("0123456789abcdefABCDEF01234567890", false)]
    // It would lead to another address.
    #[case("0123456789abcdefABCDEF01234567/.", false)]
    fn an_account_id_has_32_hex_characters(#[case] id: &str, #[case] valid: bool) {
        assert_eq!(CloudflareAccountId::try_new(id.into()).is_ok(), valid);
    }
}
