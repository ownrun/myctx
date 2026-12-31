//! How a provider knows who asks.

use myctx_secret::SecretText;
use nutype::nutype;
use reqwest::header::HeaderValue;

/// It goes out in a header, so what a header refuses, such as a line break, is no token.
#[nutype(
    validate(predicate = |token| !token.expose().is_empty() && HeaderValue::from_str(token.expose()).is_ok()),
    derive(Debug, Clone, AsRef)
)]
pub struct EmbeddingToken(SecretText);

/// It is part of the address of Workers AI. It opens nothing, but it should not be in a log.
#[nutype(
    validate(predicate = |id| id.expose().len() == 32 && id.expose().bytes().all(|b| b.is_ascii_hexdigit())),
    derive(Debug, Clone, AsRef)
)]
pub struct CloudflareAccountId(SecretText);

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("DEMO-token", true)]
    #[case("", false)]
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
