//! How a provider knows who asks.

use std::path::{Path, PathBuf};

use myctx_secret::SecretText;
use nutype::nutype;

/// The secret that a provider wants with each request.
#[nutype(derive(Debug, AsRef))]
pub struct EmbeddingToken(SecretText);

/// It is part of the address of Workers AI. It opens nothing, but it should not be in a log.
#[nutype(
    validate(predicate = |id| id.expose().len() == 32 && id.expose().bytes().all(|b| b.is_ascii_hexdigit())),
    derive(Debug, Clone, AsRef)
)]
pub struct CloudflareAccountId(SecretText);

/// A token that is read for each request, so that somebody can replace the file without a restart.
#[derive(Debug, Clone)]
pub struct TokenFile {
    pub path: PathBuf,
    /// Also checks who else may use the file, and that it has a token. This crate only calls it.
    pub read: fn(&Path) -> anyhow::Result<EmbeddingToken>,
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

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
