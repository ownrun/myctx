use std::str::FromStr;

use nutype::nutype;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;

use crate::Host;

/// The web address of a server that a person entered. The server can be below a path. Slashes at the end make no
/// difference.
#[nutype(
    sanitize(with = without_slashes_at_the_end),
    validate(with = check, error = AddressError),
    derive(Clone, Debug, PartialEq, AsRef),
    constructor(visibility = private)
)]
pub struct ServerAddress(Url);

/// It does not show what was entered, because that can have a password.
#[derive(Debug, thiserror::Error)]
pub enum AddressError {
    #[error("the address of the server must not be empty or have whitespace or control characters")]
    Characters,
    #[error("the address of the server must be a URL that starts with https:// or http://")]
    NoUrl,
    #[error("the address of the server must start with https:// or http://")]
    Scheme,
    #[error("the address of the server has no valid host")]
    Host,
    #[error("the address of the server must not have a user name or password")]
    Credentials,
    #[error("the address of the server must not have a query or fragment")]
    QueryOrFragment,
    #[error("the address of the server must not have port 0")]
    PortZero,
}

impl FromStr for ServerAddress {
    type Err = AddressError;

    fn from_str(entered: &str) -> Result<Self, AddressError> {
        let entered = entered.trim();
        // The parser drops some of them without a word.
        if entered.is_empty() || entered.contains(|c: char| c.is_control() || c.is_whitespace()) {
            return Err(AddressError::Characters);
        }
        Self::try_new(Url::parse(entered).map_err(|_not_a_url| AddressError::NoUrl)?)
    }
}

impl Serialize for ServerAddress {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Not derived: `Url` would quote a wrong address in its error, and drop some characters without a word.
impl<'de> Deserialize<'de> for ServerAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(D::Error::custom)
    }
}

fn without_slashes_at_the_end(mut url: Url) -> Url {
    let path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&path);
    url
}

/// The parser accepts hosts that nobody can look up, so the host is checked as for the connection.
fn check(url: &Url) -> Result<(), AddressError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(AddressError::Scheme);
    }
    if url
        .host_str()
        .is_none_or(|host| host.parse::<Host>().is_err())
    {
        return Err(AddressError::Host);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AddressError::Credentials);
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AddressError::QueryOrFragment);
    }
    if url.port() == Some(0) {
        return Err(AddressError::PortZero);
    }
    Ok(())
}

impl ServerAddress {
    /// Without a slash at the end. Saved logins are bound to this text, so it must stay the same.
    pub fn as_str(&self) -> &str {
        self.as_ref().as_str().trim_end_matches('/')
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use serde::de::IntoDeserializer;
    use serde::de::value::{Error, StrDeserializer};

    use super::*;

    #[rstest]
    #[case(" https://cloud.example.com/ ", "https://cloud.example.com")]
    #[case(
        "https://Example.com:8443/my%20scans///",
        "https://example.com:8443/my%20scans"
    )]
    #[case("http://127.0.0.1:8000", "http://127.0.0.1:8000")]
    #[case("http://[fd00::1]:8080", "http://[fd00::1]:8080")]
    fn slashes_at_the_end_make_no_difference(
        #[case] entered: &str,
        #[case] expected: &str,
    ) -> anyhow::Result<()> {
        let address: ServerAddress = entered.parse()?;
        assert_eq!(address.as_str(), expected);
        assert_eq!(address, expected.parse()?);
        Ok(())
    }

    #[rstest]
    #[case("")]
    #[case("   ")]
    #[case("cloud.example.com")]
    #[case("ftp://cloud.example.com")]
    #[case("file:///etc/passwd")]
    #[case("mailto:alice@example.com/")]
    #[case("https://")]
    #[case("https://cloud..example.com")]
    #[case("https://alice:secret@cloud.example.com")]
    #[case("https://alice@cloud.example.com")]
    #[case("https://alice:secret@[cloud")]
    #[case("https://cloud.example.com?a=b")]
    #[case("https://cloud.example.com#a")]
    #[case("https://cloud.example.com:0")]
    #[case("https://cloud.example.com/\r\nX-Other: 1")]
    #[case("https://cloud.example.com/with space")]
    fn refuses_other_addresses(#[case] entered: &str) {
        let refused = entered.parse::<ServerAddress>();
        assert!(refused.is_err_and(|error| !error.to_string().contains("secret")));
        let saved: StrDeserializer<'_, Error> = entered.into_deserializer();
        let refused = ServerAddress::deserialize(saved);
        assert!(refused.is_err_and(|error| !error.to_string().contains("secret")));
    }
}
